/* test_core.c — host tests for the policy plane, DNS gate, history and API.
 *
 * Runs the real pol.c / plane.c / dns.c / mon.c / hist.c / fw.c / route.c
 * against fake BPF maps (fake_bp.c), a fake upstream DNS server and real
 * loopback sockets. API replies are dumped to $OUT/api_*.json for a strict
 * JSON check by run.sh.
 */
#include "ng.h"
#include "fake_bp.h"

#include <stdio.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <signal.h>

extern int ng_quiet;

static int fails, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; \
	printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
	printf("\n"); } } while (0)

static const char *OUTDIR = ".";

/* ---------------- fake upstream ---------------- */
typedef struct { const char *name; uint16_t type; const char *data; uint32_t ttl;
                 const char *cname; } zrec;
static const zrec zone[] = {
	{ "example.com", 1, "93.184.216.34", 300, NULL },
	{ "api.example.com", 1, "93.184.216.35", 120, "edge.example.net" },
	{ "ads.example.com", 1, "198.51.100.7", 60, NULL },
	{ "blocked.example.com", 1, "203.0.113.5", 60, NULL },
	{ "time.android.com", 1, "216.239.35.0", 600, NULL },
	{ "v6.example.com", 28, "2001:db8::1", 300, NULL },
};
static int srv_fd = -1;
static uint16_t srv_port;
static int srv_queries;

static size_t put_name(uint8_t *b, const char *n)
{
	size_t o = 0;
	while (*n) {
		const char *d = strchr(n, '.');
		size_t l = d ? (size_t)(d - n) : strlen(n);
		b[o++] = (uint8_t)l;
		memcpy(b + o, n, l);
		o += l;
		n += l + (d ? 1 : 0);
	}
	b[o++] = 0;
	return o;
}

static void srv_serve(void)
{
	uint8_t q[600], r[1200];
	struct sockaddr_in from;
	socklen_t fl = sizeof from;
	ssize_t n = recvfrom(srv_fd, q, sizeof q, 0, (void *)&from, &fl);
	if (n < 17)
		return;
	srv_queries++;
	char name[256];
	size_t off = 12, k = 0;
	while (q[off]) {
		if (k)
			name[k++] = '.';
		memcpy(name + k, q + off + 1, q[off]);
		k += q[off];
		off += 1u + q[off];
	}
	name[k] = 0;
	size_t qend = off + 5;
	uint16_t qtype = (uint16_t)((q[off + 1] << 8) | q[off + 2]);
	if (!strcmp(name, "silent.example.com"))
		return;
	memcpy(r, q, qend);
	r[2] = 0x81;
	r[3] = 0x80;
	r[6] = r[7] = r[8] = r[9] = r[10] = r[11] = 0;
	size_t o = qend;
	int an = 0;
	for (size_t i = 0; i < sizeof zone / sizeof zone[0]; i++) {
		const zrec *z = &zone[i];
		if (strcasecmp(z->name, name) || (z->type != qtype && !z->cname))
			continue;
		uint16_t owner_ptr = 0xc00c;
		if (z->cname) {
			r[o++] = 0xc0; r[o++] = 0x0c;
			r[o++] = 0; r[o++] = 5; r[o++] = 0; r[o++] = 1;
			r[o++] = 0; r[o++] = 0; r[o++] = 0x0e; r[o++] = 0x10;
			size_t lenpos = o;
			o += 2;
			size_t start = o;
			o += put_name(r + o, z->cname);
			r[lenpos] = (uint8_t)((o - start) >> 8);
			r[lenpos + 1] = (uint8_t)(o - start);
			owner_ptr = (uint16_t)(0xc000 | start);
			an++;
			if (z->type != qtype)
				break;
		}
		r[o++] = (uint8_t)(owner_ptr >> 8);
		r[o++] = (uint8_t)owner_ptr;
		r[o++] = 0; r[o++] = (uint8_t)z->type; r[o++] = 0; r[o++] = 1;
		r[o++] = (uint8_t)(z->ttl >> 24); r[o++] = (uint8_t)(z->ttl >> 16);
		r[o++] = (uint8_t)(z->ttl >> 8); r[o++] = (uint8_t)z->ttl;
		if (z->type == 1) {
			r[o++] = 0; r[o++] = 4;
			inet_pton(AF_INET, z->data, r + o);
			o += 4;
		} else {
			r[o++] = 0; r[o++] = 16;
			inet_pton(AF_INET6, z->data, r + o);
			o += 16;
		}
		an++;
	}
	if (!an)
		r[3] = 0x83; /* NXDOMAIN */
	r[7] = (uint8_t)an;
	sendto(srv_fd, r, o, 0, (void *)&from, fl);
}

/* ---------------- uid / network attribution hooks ---------------- */
static struct { uint16_t port; uint32_t uid, netid; } portmap[64];
static int n_portmap;
static uint32_t test_uid_of_port(uint16_t p)
{
	for (int i = 0; i < n_portmap; i++)
		if (portmap[i].port == p)
			return portmap[i].uid;
	return NG_UID_NONE;
}
static uint32_t test_netid_of_port(uint16_t p)
{
	for (int i = 0; i < n_portmap; i++)
		if (portmap[i].port == p)
			return portmap[i].netid;
	return 0;
}
static uint32_t next_netid; /* the network the next client's lookups name */
static void map_port(uint16_t p, uint32_t uid)
{
	portmap[n_portmap % 64].port = p;
	portmap[n_portmap % 64].uid = uid;
	portmap[n_portmap % 64].netid = next_netid;
	n_portmap++;
}

/* the host may not SO_MARK: remember what the gate asked for */
static uint32_t marked[32];
static int n_marked;
static int test_mark_socket(int fd, uint32_t netid)
{
	(void)fd;
	marked[n_marked++ % 32] = netid;
	return 0;
}
static int was_marked(uint32_t netid)
{
	for (int i = 0; i < n_marked && i < 32; i++)
		if (marked[i] == netid)
			return 1;
	return 0;
}

/* a mobile carrier's resolver: no name of the home network exists there */
static int car_fd = -1, car_queries;
static uint16_t car_port;
static void car_serve(void)
{
	uint8_t q[600];
	struct sockaddr_in from;
	socklen_t fl = sizeof from;
	ssize_t n = recvfrom(car_fd, q, sizeof q, 0, (void *)&from, &fl);
	if (n < 17)
		return;
	car_queries++;
	q[2] = 0x81;
	q[3] = 0x83; /* NXDOMAIN */
	memset(q + 6, 0, 6);
	sendto(car_fd, q, (size_t)n, 0, (void *)&from, fl);
}

/* ---------------- loop driver ---------------- */
static uint16_t gate_port;

static void pump_once(int extra_fd, int timeout_ms)
{
	struct pollfd pf[5 + NG_UP_SLOTS];
	int n = 0;
	int fds[5] = { dns_gate_fd4(), dns_gate_tcp_fd(), srv_fd, car_fd, extra_fd };
	for (int i = 0; i < 5 + NG_UP_SLOTS; i++) {
		int fd = i < 5 ? fds[i] : dns_upstream_fd(i - 5);
		if (fd >= 0) {
			pf[n].fd = fd;
			pf[n].events = POLLIN;
			pf[n].revents = 0;
			n++;
		}
	}
	poll(pf, (nfds_t)n, timeout_ms);
	for (int i = 0; i < n; i++) {
		if (!(pf[i].revents & POLLIN))
			continue;
		int fd = pf[i].fd;
		if (fd == dns_gate_fd4())
			dns_gate_handle_udp(fd, 4);
		else if (fd == dns_gate_tcp_fd())
			dns_gate_handle_tcp(fd);
		else if (fd == srv_fd)
			srv_serve();
		else if (fd == car_fd)
			car_serve();
		else /* an upstream socket, if it is still the one polled */
			for (int k = 0; k < NG_UP_SLOTS; k++)
				if (dns_upstream_fd(k) == fd) {
					dns_upstream_readable(k);
					break;
				}
	}
	dns_tick();
}

static size_t build_query(uint8_t *q, const char *name, uint16_t qtype, uint16_t id)
{
	memset(q, 0, 12);
	q[0] = (uint8_t)(id >> 8);
	q[1] = (uint8_t)id;
	q[2] = 0x01;
	q[5] = 1;
	size_t o = 12 + put_name(q + 12, name);
	q[o++] = 0; q[o++] = (uint8_t)qtype; q[o++] = 0; q[o++] = 1;
	return o;
}

typedef struct { int got; uint8_t rcode; int an; uint8_t buf[1500]; size_t len; } reply;

/* send a UDP query as `uid`; pump until the reply or wait_ms */
static int cli_open(uint32_t uid)
{
	int c = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = { .sin_family = AF_INET };
	inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
	bind(c, (void *)&a, sizeof a);
	socklen_t al = sizeof a;
	getsockname(c, (void *)&a, &al);
	map_port(ntohs(a.sin_port), uid);
	return c;
}

static void cli_send(int c, const char *name, uint16_t qtype)
{
	uint8_t q[300];
	size_t ql = build_query(q, name, qtype, 0x1234);
	struct sockaddr_in g = { .sin_family = AF_INET, .sin_port = htons(gate_port) };
	inet_pton(AF_INET, "127.0.0.1", &g.sin_addr);
	sendto(c, q, ql, 0, (void *)&g, sizeof g);
}

static reply cli_wait(int c, int wait_ms)
{
	reply r;
	memset(&r, 0, sizeof r);
	long long until = now_ms() + wait_ms;
	while (now_ms() < until) {
		pump_once(c, 20);
		struct pollfd pf = { .fd = c, .events = POLLIN };
		if (poll(&pf, 1, 0) > 0) {
			ssize_t n = recv(c, r.buf, sizeof r.buf, 0);
			if (n >= 12) {
				r.got = 1;
				r.len = (size_t)n;
				r.rcode = r.buf[3] & 0x0f;
				r.an = (r.buf[6] << 8) | r.buf[7];
				CHECK(r.buf[0] == 0x12 && r.buf[1] == 0x34, "reply id preserved");
			}
			break;
		}
	}
	return r;
}

static reply query(uint32_t uid, const char *name, uint16_t qtype, int wait_ms)
{
	int c = cli_open(uid);
	cli_send(c, name, qtype);
	reply r = cli_wait(c, wait_ms);
	close(c);
	return r;
}

/* ---------------- map helpers ---------------- */
static struct ng_verdict *row4(uint32_t uid, const char *ip)
{
	struct ng_key4 k = { .uid = uid };
	inet_pton(AF_INET, ip, &k.daddr);
	return fake_bp_ptr("pol4", &k);
}

static struct ng_verdict *row6(uint32_t uid, const char *ip)
{
	struct ng_key6 k = { .uid = uid };
	inet_pton(AF_INET6, ip, k.daddr);
	return fake_bp_ptr("pol6", &k);
}

static long long ttl_left_s(const struct ng_verdict *v)
{
	return v->expires_ns ? ((long long)v->expires_ns - now_ns()) / 1000000000LL : -1;
}

/* ---------------- API helpers ---------------- */
static int test_gate_of_cookie(uint64_t c) { return c == 77 ? 0 : -1; }

static char *api(const char *method, const char *body, const char *dump)
{
	sbuf o;
	sb_init(&o);
	api_route(method, body ? body : "", body ? strlen(body) : 0, &o);
	if (dump) {
		char p[512];
		snprintf(p, sizeof p, "%s/api_%s.json", OUTDIR, dump);
		FILE *f = fopen(p, "w");
		if (f) {
			fputs(o.b ? o.b : "", f);
			fclose(f);
		}
	}
	return o.b ? o.b : strdup("");
}

static long jnum_of(const char *js, const char *key)
{
	char pat[64];
	snprintf(pat, sizeof pat, "\"%s\":", key);
	const char *p = strstr(js, pat);
	return p ? atol(p + strlen(pat)) : -999;
}

/* ---------------- fake iptables ---------------- */
static int fw_reject_xt;
static char last_blob4[16384];
static int fake_sh(const char *cmd, const char *input, char *out, size_t on)
{
	if (out && on)
		out[0] = 0;
	if (strstr(cmd, "-S OUTPUT")) {
		snprintf(out, on, "-A OUTPUT -j DD\n");
		return 0;
	}
	if (input && strstr(cmd, "iptables-restore")) {
		if (!strstr(cmd, "--noflush"))
			return 99; /* would wipe netd's chains */
		if (fw_reject_xt && strstr(input, "-m bpf")) {
			snprintf(out, on, "iptables-restore: line 9 failed");
			return 1;
		}
		if (!strncmp(cmd, "iptables", 8))
			snprintf(last_blob4, sizeof last_blob4, "%s", input);
		return 0;
	}
	return 0;
}

/* ---------------- tests ---------------- */
static uint32_t host_rule_id(const char *pkg, const char *pat)
{
	app_rule *a = pol_app_find(pkg);
	for (int h = 0; a && h < a->nhosts; h++)
		if (!strcmp(a->hosts[h].pattern, pat))
			return a->hosts[h].rule_id;
	return 0;
}

static void write_str(const char *path, const char *s)
{
	FILE *f = fopen(path, "w");
	fputs(s, f);
	fclose(f);
}

/* ---------------- ABX (Android Binary XML) fixtures ----------------
 * Same encoding as BinaryXmlSerializer on the phone: token byte
 * event | type << 4, big-endian u16 lengths, interned names (0xffff
 * introduces a new one). Real bytes from MagicOS 10.0.0.165:
 * 2f|00 04|00 10|"airplane_mode_on". */
typedef struct { unsigned char b[16384]; size_t n; const char *pool[64]; int np; } abxw;
static void aw8(abxw *w, int v) { w->b[w->n++] = (unsigned char)v; }
static void aw16(abxw *w, unsigned v) { aw8(w, v >> 8 & 255); aw8(w, v & 255); }
static void awutf(abxw *w, const char *s)
{
	size_t l = strlen(s);
	aw16(w, (unsigned)l);
	memcpy(w->b + w->n, s, l);
	w->n += l;
}
static void awint(abxw *w, const char *s)
{
	for (int i = 0; i < w->np; i++)
		if (!strcmp(w->pool[i], s)) { aw16(w, (unsigned)i); return; }
	aw16(w, 0xffff);
	awutf(w, s);
	w->pool[w->np++] = s;
}
static void abx_begin(abxw *w)
{
	w->n = 0; w->np = 0;
	memcpy(w->b, "ABX\0", 4); w->n = 4;
	aw8(w, 0x10);                                   /* START_DOCUMENT */
	aw8(w, 0x32); awint(w, "settings");             /* START_TAG */
	aw8(w, 0x2f); awint(w, "version"); awutf(w, "235");
}
static void abx_end(abxw *w)
{
	aw8(w, 0x33); awint(w, "settings");             /* END_TAG */
	aw8(w, 0x11);                                   /* END_DOCUMENT */
}
/* <setting id name value package/>; order "vn" puts value before name */
static void abx_setting(abxw *w, int id, const char *name, const char *value, const char *order)
{
	char ids[16];
	snprintf(ids, sizeof ids, "%d", id);
	aw8(w, 0x32); awint(w, "setting");
	aw8(w, 0x2f); awint(w, "id"); awutf(w, ids);
	for (const char *o = order; *o; o++) {
		if (*o == 'n') { aw8(w, 0x2f); awint(w, "name"); awutf(w, name); }
		if (*o == 'v') { aw8(w, 0x2f); awint(w, "value"); awutf(w, value); }
	}
	aw8(w, 0x2f); awint(w, "package"); awutf(w, "android");
	aw8(w, 0xcf); awint(w, "preserve_in_restore");  /* BOOLEAN_TRUE attr */
	aw8(w, 0x6f); awint(w, "flags"); aw16(w, 0); aw16(w, 7); /* INT attr */
	aw8(w, 0x33); awint(w, "setting");
}
static void abx_save(const char *path, abxw *w)
{
	FILE *f = fopen(path, "wb");
	fwrite(w->b, 1, w->n, f);
	fclose(f);
}
/* independent reader: value of <setting name=key>, "" if absent */
static const char *abx_get(const char *path, const char *key)
{
	static char res[128];
	unsigned char buf[16384];
	const char *pool[256]; size_t pl[256]; int np = 0;
	FILE *f = fopen(path, "rb");
	size_t n = fread(buf, 1, sizeof buf, f), o = 4;
	fclose(f);
	char nm[128] = "", val[128] = "";
	int have = 0;
	res[0] = 0;
	while (o < n) {
		int t = buf[o++], ev = t & 15, ty = t >> 4;
		if (ev == 2 || ev == 3 || ev == 15) {         /* interned name */
			unsigned i = buf[o] << 8 | buf[o + 1]; o += 2;
			const char *s; size_t l;
			if (i == 0xffff) {
				l = buf[o] << 8 | buf[o + 1]; o += 2;
				s = (const char *)buf + o; o += l;
				pool[np] = s; pl[np++] = l;
			} else { s = pool[i]; l = pl[i]; }
			if (ev == 2) { have = 1; nm[0] = val[0] = 0; continue; }
			if (ev == 3) {
				if (have && !strcmp(nm, key)) snprintf(res, sizeof res, "%s", val);
				have = 0;
				continue;
			}
			char an[64]; snprintf(an, sizeof an, "%.*s", (int)l, s);
			if (ty == 2) {
				size_t vl = buf[o] << 8 | buf[o + 1]; o += 2;
				if (!strcmp(an, "name")) snprintf(nm, sizeof nm, "%.*s", (int)vl, buf + o);
				if (!strcmp(an, "value")) snprintf(val, sizeof val, "%.*s", (int)vl, buf + o);
				o += vl;
			} else if (ty == 6) o += 4;
		}
	}
	return res;
}

static void test_abx_pin(void)
{
	printf("[abx radio pin]\n");
	char p[600];
	snprintf(p, sizeof p, "%s/settings_global.abx", OUTDIR);
	abxw w;
	/* the airplane key comes first, so the "name"/"value" strings are
	 * introduced inside an attribute that gets rewritten */
	abx_begin(&w);
	abx_setting(&w, 1, "airplane_mode_on", "0", "nv");
	abx_setting(&w, 2, "device_name", "HONOR Magic V5", "nv");
	abx_setting(&w, 3, "wifi_on", "2", "vn");
	abx_setting(&w, 4, "mobile_data", "1", "nv");
	abx_setting(&w, 5, "mobile_data3", "1", "nv");
	abx_setting(&w, 6, "mobile_data_always_on", "1", "nv");
	abx_setting(&w, 7, "airplane_mode_toggleable_radios", "bluetooth, wifi,cell,nfc", "nv");
	abx_setting(&w, 8, "bluetooth_on", "1", "nv");
	abx_end(&w);
	abx_save(p, &w);
	CHECK(ng_abx_secure_file(p, 1) == 5, "check counts 5 unpinned values");
	CHECK(!strcmp(abx_get(p, "airplane_mode_on"), "0"), "check mode does not write");
	CHECK(ng_abx_secure_file(p, 0) == 5, "pin rewrites 5 values");
	CHECK(!strcmp(abx_get(p, "airplane_mode_on"), "1"), "airplane on: %s", abx_get(p, "airplane_mode_on"));
	CHECK(!strcmp(abx_get(p, "wifi_on"), "0"), "wifi off (value before name)");
	CHECK(!strcmp(abx_get(p, "mobile_data"), "0") && !strcmp(abx_get(p, "mobile_data3"), "0"),
	      "mobile data off incl. per-subscription key");
	CHECK(!strcmp(abx_get(p, "mobile_data_always_on"), "1"), "lookalike key untouched");
	CHECK(!strcmp(abx_get(p, "airplane_mode_toggleable_radios"), "bluetooth,nfc"),
	      "toggleable keeps non-data radios: %s", abx_get(p, "airplane_mode_toggleable_radios"));
	CHECK(!strcmp(abx_get(p, "device_name"), "HONOR Magic V5") &&
	      !strcmp(abx_get(p, "bluetooth_on"), "1"), "unrelated settings intact");
	CHECK(ng_abx_secure_file(p, 1) == 0, "verifies as pinned");
	CHECK(ng_abx_secure_file(p, 0) == 0, "idempotent");

	abx_begin(&w);
	abx_setting(&w, 1, "airplane_mode_toggleable_radios", "wifi,cell", "nv");
	abx_setting(&w, 2, "airplane_mode_on", "1", "nv");
	abx_end(&w);
	abx_save(p, &w);
	CHECK(ng_abx_secure_file(p, 0) == 1 &&
	      !strcmp(abx_get(p, "airplane_mode_toggleable_radios"), "location"),
	      "only data radios -> placeholder");

	abx_begin(&w);
	abx_setting(&w, 1, "wifi_on", "1", "nv");
	abx_end(&w);
	abx_save(p, &w);
	CHECK(ng_abx_secure_file(p, 0) == -3 && !strcmp(abx_get(p, "wifi_on"), "1"),
	      "no airplane key: refuse, file untouched");

	abx_begin(&w);
	abx_setting(&w, 1, "airplane_mode_on", "0", "nv");
	w.n -= 9; /* truncated mid-element */
	abx_save(p, &w);
	CHECK(ng_abx_secure_file(p, 0) == -2, "truncated file refused");
	FILE *f = fopen(p, "w");
	fputs("<?xml version='1.0'?><settings/>", f);
	fclose(f);
	CHECK(ng_abx_secure_file(p, 1) == -2, "text XML refused");
	snprintf(p, sizeof p, "%s/no_such_file.abx", OUTDIR);
	CHECK(ng_abx_secure_file(p, 0) == -1, "missing file -> I/O error");
}

/* ---------------- persistent_properties fixtures (init's protobuf) ---------------- */
static size_t pb_rec(unsigned char *b, const char *k, const char *v)
{
	size_t kl = strlen(k), vl = strlen(v), rl = 2 + kl + 2 + vl, o = 0;
	b[o++] = 0x0a; b[o++] = (unsigned char)rl;
	b[o++] = 0x0a; b[o++] = (unsigned char)kl; memcpy(b + o, k, kl); o += kl;
	b[o++] = 0x12; b[o++] = (unsigned char)vl; memcpy(b + o, v, vl); o += vl;
	return o;
}
/* value of a record, "" if absent, "<dup>" if present twice */
static const char *pb_get(const unsigned char *b, size_t n, const char *k)
{
	static char res[64];
	int hits = 0;
	res[0] = 0;
	for (size_t o = 0; o + 2 <= n;) {
		size_t rl = b[o + 1], q = o + 2, e = o + 2 + rl;
		const unsigned char *nm = NULL, *vv = NULL; size_t nl = 0, vl = 0;
		while (q < e) {
			int f = b[q] >> 3; size_t l = b[q + 1];
			if (f == 1) { nm = b + q + 2; nl = l; } else { vv = b + q + 2; vl = l; }
			q += 2 + l;
		}
		if (nm && nl == strlen(k) && !memcmp(nm, k, nl)) {
			hits++;
			snprintf(res, sizeof res, "%.*s", (int)vl, vv ? (const char *)vv : "");
		}
		o = e;
	}
	if (hits > 1)
		snprintf(res, sizeof res, "<dup>");
	return res;
}
static size_t slurp(const char *path, unsigned char *b, size_t cap)
{
	FILE *f = fopen(path, "rb");
	if (!f) return 0;
	size_t n = fread(b, 1, cap, f);
	fclose(f);
	return n;
}
static void spit(const char *path, const void *b, size_t n)
{
	FILE *f = fopen(path, "wb");
	fwrite(b, 1, n, f);
	fclose(f);
}

static void test_prop_pin(void)
{
	printf("[persistent_properties pin]\n");
	unsigned char in[512], *out = NULL;
	size_t n = 0, on = 0;
	n += pb_rec(in + n, "persist.sys.timezone", "Europe/Prague");
	n += pb_rec(in + n, "persist.radio.airplane_mode_on", "false");
	n += pb_rec(in + n, "persist.sys.usb.config", "adb");
	CHECK(ng_prop_pin_buf(in, n, &out, &on) == 1 && out, "false -> rewritten");
	CHECK(out && !strcmp(pb_get(out, on, "persist.radio.airplane_mode_on"), "true"), "now true");
	CHECK(out && !strcmp(pb_get(out, on, "persist.sys.timezone"), "Europe/Prague") &&
	      !strcmp(pb_get(out, on, "persist.sys.usb.config"), "adb"), "other records kept");
	CHECK(out && ng_prop_pin_buf(out, on, NULL, NULL) == 0, "pinned result verifies");
	free(out);
	n = pb_rec(in, "persist.sys.timezone", "Europe/Prague");
	CHECK(ng_prop_pin_buf(in, n, &out, &on) == 1 && out &&
	      !strcmp(pb_get(out, on, "persist.radio.airplane_mode_on"), "true"), "missing -> appended");
	free(out);
	n = pb_rec(in, "persist.radio.airplane_mode_on", "true");
	n += pb_rec(in + n, "persist.radio.airplane_mode_on", "0");
	CHECK(ng_prop_pin_buf(in, n, &out, &on) == 1 && out &&
	      !strcmp(pb_get(out, on, "persist.radio.airplane_mode_on"), "true"), "duplicates collapse");
	free(out);
	in[0] = 0x0a; in[1] = 60; /* record longer than the file */
	CHECK(ng_prop_pin_buf(in, 10, &out, &on) == -2, "truncated refused");
	CHECK(ng_prop_pin_buf(in, 0, &out, &on) == 1 && out, "empty file gets the record");
	free(out);
}

static void test_abx_strict(void)
{
	printf("[abx documents must be complete]\n");
	abxw w;
	abx_begin(&w);
	abx_setting(&w, 1, "airplane_mode_on", "1", "nv");
	abx_end(&w);
	unsigned char *out = NULL;
	size_t on = 0;
	CHECK(ng_abx_pin_buf(w.b, w.n, 0, &out, &on) == 0 && !out, "valid document");
	CHECK(ng_abx_pin_buf(w.b, w.n - 1, 0, &out, &on) == -2, "no END_DOCUMENT -> incomplete");
	size_t cut = w.n - 1 - 3; /* drop </settings> + END_DOCUMENT */
	CHECK(ng_abx_pin_buf(w.b, cut, 0, &out, &on) == -2, "unbalanced tags -> incomplete");
	w.b[w.n++] = 0x10;
	CHECK(ng_abx_pin_buf(w.b, w.n, 0, &out, &on) == -2, "bytes after the document");
	abx_begin(&w);
	abx_setting(&w, 1, "screen_brightness", "80", "nv");
	abx_end(&w);
	CHECK(ng_abx_pin_buf(w.b, w.n, 0, &out, &on) == 0, "secure/system: no radio keys needed");
	CHECK(ng_abx_pin_buf(w.b, w.n, NG_ABX_PIN, &out, &on) == -3, "global without airplane refused");
}

static void doc_global(abxw *w, const char *ap, const char *wifi, const char *devname)
{
	abx_begin(w);
	abx_setting(w, 1, "airplane_mode_on", ap, "nv");
	abx_setting(w, 2, "wifi_on", wifi, "nv");
	abx_setting(w, 3, "device_name", devname, "nv");
	abx_setting(w, 4, "airplane_mode_toggleable_radios", "bluetooth,wifi", "nv");
	abx_end(w);
}

static void persist_settle(void)
{
	for (int i = 0; i < 20; i++) {
		struct pollfd pf = { persist_fd(), POLLIN, 0 };
		if (poll(&pf, 1, 20) > 0)
			persist_on_event();
	}
	persist_tick(now_ms() + 1000);
}

static void test_persist(void)
{
	printf("[session settings reach the disk behind the pins]\n");
	char users[600], pdir[600], preal[600], path[700], path2[700];
	snprintf(users, sizeof users, "%s/p_users", OUTDIR);
	snprintf(pdir, sizeof pdir, "%s/p_prop", OUTDIR);
	snprintf(preal, sizeof preal, "%s/p_real", OUTDIR);
	mkdir(users, 0700); mkdir(pdir, 0700); mkdir(preal, 0700);
	persist_set_paths(users, pdir, preal, 1);

	abxw w;
	doc_global(&w, "1", "0", "AtBind");            /* shadow as bound */
	snprintf(path, sizeof path, "%s/settings_global.xml", users);
	spit(path, w.b, w.n);
	doc_global(&w, "0", "1", "Session");          /* the provider's flush */
	snprintf(path, sizeof path, "%s/settings_global.xml.new", users);
	spit(path, w.b, w.n);
	abx_begin(&w);
	abx_setting(&w, 1, "screen_off_timeout", "60000", "nv");
	abx_end(&w);
	snprintf(path, sizeof path, "%s/settings_secure.xml", users);
	spit(path, w.b, w.n);
	snprintf(path, sizeof path, "%s/settings_secure.xml.new", users);
	spit(path, w.b, w.n);
	unsigned char pb[256];
	size_t pn = pb_rec(pb, "persist.sys.timezone", "Asia/Tokyo");
	pn += pb_rec(pb + pn, "persist.radio.airplane_mode_on", "false");
	snprintf(path, sizeof path, "%s/persistent_properties", pdir);
	spit(path, pb, pn);

	CHECK(persist_init() >= 0, "inotify ready");
	persist_tick(now_ms() + 1000);                 /* catch-up pass */
	snprintf(path, sizeof path, "%s/settings_global.xml.bak", users);
	CHECK(!strcmp(abx_get(path, "airplane_mode_on"), "1") &&
	      !strcmp(abx_get(path, "wifi_on"), "0") &&
	      !strcmp(abx_get(path, "airplane_mode_toggleable_radios"), "bluetooth"),
	      "global .bak: radios pinned");
	CHECK(!strcmp(abx_get(path, "device_name"), "Session"), "global .bak: session values");
	snprintf(path2, sizeof path2, "%s/settings_global.xml", users);
	CHECK(!strcmp(abx_get(path2, "airplane_mode_on"), "0") &&
	      !strcmp(abx_get(path2, "device_name"), "Session"),
	      "shadow follows the session unpinned (framework restart)");
	snprintf(path, sizeof path, "%s/settings_secure.xml.bak", users);
	CHECK(!strcmp(abx_get(path, "screen_off_timeout"), "60000"), "secure .bak as written");
	unsigned char got[512];
	snprintf(path, sizeof path, "%s/persistent_properties", preal);
	size_t gn = slurp(path, got, sizeof got);
	CHECK(!strcmp(pb_get(got, gn, "persist.radio.airplane_mode_on"), "true") &&
	      !strcmp(pb_get(got, gn, "persist.sys.timezone"), "Asia/Tokyo"),
	      "real persistent_properties: pinned + session props");

	/* a later flush arrives through inotify */
	doc_global(&w, "0", "1", "Later");
	snprintf(path, sizeof path, "%s/settings_global.xml.new", users);
	spit(path, w.b, w.n);
	persist_settle();
	snprintf(path2, sizeof path2, "%s/settings_global.xml.bak", users);
	CHECK(!strcmp(abx_get(path2, "device_name"), "Later") &&
	      !strcmp(abx_get(path2, "airplane_mode_on"), "1"), "event-driven update");

	/* a flush caught mid-write never replaces a good .bak */
	doc_global(&w, "0", "1", "Torn!");
	spit(path, w.b, w.n - 5);
	persist_settle();
	CHECK(!strcmp(abx_get(path2, "device_name"), "Later"), "torn .new ignored");
	spit(path, w.b, w.n);
	persist_settle();
	CHECK(!strcmp(abx_get(path2, "device_name"), "Torn!"), "completed write propagated");

	/* init rewrote the tmpfs copy */
	pn = pb_rec(pb, "persist.sys.timezone", "UTC");
	pn += pb_rec(pb + pn, "persist.radio.airplane_mode_on", "false");
	snprintf(path, sizeof path, "%s/persistent_properties", pdir);
	spit(path, pb, pn);
	persist_settle();
	snprintf(path, sizeof path, "%s/persistent_properties", preal);
	gn = slurp(path, got, sizeof got);
	CHECK(!strcmp(pb_get(got, gn, "persist.sys.timezone"), "UTC") &&
	      !strcmp(pb_get(got, gn, "persist.radio.airplane_mode_on"), "true"), "prop update");

	/* the provider's daily fallback copy is re-pinned */
	doc_global(&w, "0", "1", "Fallback");
	snprintf(path, sizeof path, "%s/settings_global.xml.fallback", users);
	spit(path, w.b, w.n);
	persist_settle();
	CHECK(!strcmp(abx_get(path, "airplane_mode_on"), "1") &&
	      !strcmp(abx_get(path, "device_name"), "Fallback"), "fallback re-pinned");

	int tmps = 0;
	DIR *dd = opendir(users);
	for (struct dirent *de; dd && (de = readdir(dd));)
		tmps += strstr(de->d_name, ".ngtmp") != NULL;
	if (dd)
		closedir(dd);
	CHECK(tmps == 0, "no temp files left (%d)", tmps);
	sbuf o; sb_init(&o);
	persist_json(&o);
	CHECK(o.b && strstr(o.b, "\"global\":{\"ok_ms\":") && !strstr(o.b, "\"pending\":true"),
	      "status json: %s", o.b ? o.b : "");
	sb_free(&o);
}

/* `netgated detach` stops a live daemon first, and only that */
static pid_t fake_daemon(const char *comm, int ignore_term)
{
	int pfd[2];
	char c;
	if (pipe(pfd) < 0)
		return -1;
	pid_t p = fork();
	if (p == 0) {
		prctl(PR_SET_NAME, comm);
		signal(SIGTERM, ignore_term ? SIG_IGN : SIG_DFL);
		if (write(pfd[1], "x", 1) != 1)
			_exit(1);
		for (;;)
			pause();
	}
	if (read(pfd[0], &c, 1) != 1)
		p = -1;
	close(pfd[0]);
	close(pfd[1]);
	char path[512], num[32];
	snprintf(path, sizeof path, "%s/fake.pid", OUTDIR);
	int n = snprintf(num, sizeof num, "%d", (int)p);
	write_file_atomic(path, num, (size_t)n);
	return p;
}

static void test_stop_daemon(void)
{
	char path[512];
	snprintf(path, sizeof path, "%s/fake.pid", OUTDIR);
	void (*old)(int) = signal(SIGCHLD, SIG_IGN); /* reaped like under init */
	unlink(path);
	CHECK(stop_daemon(path, "netgated", 500) == 0, "no pidfile: nothing to stop");
	pid_t p = fake_daemon("netgated", 0);
	CHECK(p > 1 && stop_daemon(path, "netgated", 2000) == 1 && kill(p, 0) < 0, "SIGTERM stops it");
	CHECK(stop_daemon(path, "netgated", 500) == 0, "stale pidfile");
	p = fake_daemon("netgated", 1);
	CHECK(p > 1 && stop_daemon(path, "netgated", 200) == 1 && kill(p, 0) < 0, "SIGKILL after the timeout");
	p = fake_daemon("someone", 0);
	CHECK(p > 1 && stop_daemon(path, "netgated", 200) == 0 && kill(p, 0) == 0, "a reused pid is left alone");
	if (p > 1)
		kill(p, SIGKILL);
	unlink(path);
	signal(SIGCHLD, old);
}

int main(int argc, char **argv)
{
	if (argc > 1)
		OUTDIR = argv[1];
	ng_quiet = getenv("NG_VERBOSE") ? 0 : 1;
	dns_uid_of_port = test_uid_of_port;
	dns_netid_of_port = test_netid_of_port;
	dns_mark_socket = test_mark_socket;
	fw_sh = fake_sh;

	char pol_path[512], hist_path[512];
	snprintf(pol_path, sizeof pol_path, "%s/policy.json", OUTDIR);
	snprintf(hist_path, sizeof hist_path, "%s/history.tsv", OUTDIR);
	g_d.policy_path = pol_path;
	g_d.no_radio = 1;
	g_d.start_ms = now_ms();

	/* upstream */
	srv_fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in sa = { .sin_family = AF_INET };
	inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
	bind(srv_fd, (void *)&sa, sizeof sa);
	socklen_t sl = sizeof sa;
	getsockname(srv_fd, (void *)&sa, &sl);
	srv_port = ntohs(sa.sin_port);
	car_fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in ca = { .sin_family = AF_INET };
	inet_pton(AF_INET, "127.0.0.1", &ca.sin_addr);
	bind(car_fd, (void *)&ca, sizeof ca);
	sl = sizeof ca;
	getsockname(car_fd, (void *)&ca, &sl);
	car_port = ntohs(ca.sin_port);

	char polj[4096];
	snprintf(polj, sizeof polj,
	  "{\"mode\":\"enforce\",\"default\":\"deny\",\"prompt_timeout_ms\":5000,"
	  "\"dns_open_default\":true,\"learn_floor_s\":0,\"cache_ttl_floor\":30,"
	  "\"upstream_dns\":[\"127.0.0.1:%u\"],"
	  "\"apps\":["
	  " {\"pkg\":\"com.test.allowed\",\"hosts\":[{\"host\":\"example.com\",\"action\":\"allow\",\"rule_id\":7}]},"
	  " {\"pkg\":\"com.test.killed\",\"action\":\"kill\"},"
	  " {\"pkg\":\"com.test.denyhost\",\"hosts\":[{\"host\":\"=ads.example.com\",\"action\":\"deny\"},"
	  "   {\"host\":\"*.Example.COM.\",\"action\":\"allow\"}]},"
	  " {\"pkg\":\"com.test.ask\",\"action\":\"ask\"},"
	  " {\"pkg\":\"com.test.full\",\"action\":\"allow\"},"
	  " {\"pkg\":\"system\",\"hosts\":[{\"host\":\"time.android.com\",\"action\":\"allow\"}]}"
	  "],\"ip_rules\":[{\"dest\":\"203.0.113.5\",\"pkg\":\"com.test.allowed\",\"action\":\"deny\"}]}",
	  srv_port);
	write_str(pol_path, polj);

	printf("[policy load + apply]\n");
	CHECK(pol_load(pol_path) == 0, "policy loads");
	CHECK(pol_pkg_count() == 7, "packages.list parsed (%d)", pol_pkg_count());
	pol_apply_bpf();
	struct ng_uid_act *ua;
	uint32_t u = 10103;
	ua = fake_bp_ptr("uid_action", &u);
	CHECK(ua && ua->action == NG_ACT_KILL, "killed app -> KILL row");
	u = 10105;
	ua = fake_bp_ptr("uid_action", &u);
	CHECK(ua && ua->action == NG_ACT_DENY, "ask app -> DENY at packet level");
	u = 10106;
	ua = fake_bp_ptr("uid_action", &u);
	CHECK(ua && ua->action == NG_ACT_ALLOW, "allowed app -> ALLOW row");
	u = 10101;
	CHECK(!fake_bp_ptr("uid_action", &u), "no row for app following default");
	struct ng_verdict *v = row4(NG_UID_ANY, "127.0.0.1");
	CHECK(v && v->dport == 53 && v->action == NG_ACT_ALLOW, "upstream row is port-53 only");
	v = row4(10101, "203.0.113.5");
	CHECK(v && v->action == NG_ACT_DENY, "ip deny rule row");
	CHECK(host_rule_id("com.test.allowed", "example.com") == 7, "stored rule id kept");
	CHECK(host_rule_id("com.test.denyhost", "example.com") != 0, "host pattern normalized");
	uint32_t z = 0;
	struct ng_flags *fl = fake_bp_ptr("flags", &z);
	CHECK(fl && fl->mode == NG_MODE_ENFORCE && !fl->default_allow && !fl->sys_allow,
	      "flags written");

	/* the gate binds a fixed port; pick a free one */
	{
		int probe = socket(AF_INET, SOCK_DGRAM, 0);
		struct sockaddr_in pa = { .sin_family = AF_INET };
		inet_pton(AF_INET, "127.0.0.1", &pa.sin_addr);
		bind(probe, (void *)&pa, sizeof pa);
		socklen_t pl = sizeof pa;
		getsockname(probe, (void *)&pa, &pl);
		gate_port = ntohs(pa.sin_port);
		close(probe);
	}
	CHECK(dns_gate_start("127.0.0.1", gate_port) == 0, "gate up on %u: %s",
	      gate_port, dns_last_error());
	CHECK(fake_bp_count("exempt") == 1, "upstream socket cookie exempted");

	printf("[learn on allow rule]\n");
	reply r = query(10101, "api.example.com", 1, 2000);
	CHECK(r.got && r.rcode == 0 && r.an == 2, "answer via CNAME (rcode %u an %d)", r.rcode, r.an);
	v = row4(10101, "93.184.216.35");
	CHECK(v && v->action == NG_ACT_ALLOW && v->rule_id == 7, "learned row, rule 7");
	CHECK(v && ttl_left_s(v) >= 110 && ttl_left_s(v) <= 121,
	      "learned TTL from the answer (got %lld)", v ? ttl_left_s(v) : -1);
	CHECK(!row4(10102, "93.184.216.35"), "not opened for other uids");

	printf("[open: no rule]\n");
	int sent_before = srv_queries;
	r = query(10102, "example.com", 1, 2000);
	CHECK(r.got && r.rcode == 0 && r.an == 1, "answered");
	CHECK(!row4(10102, "93.184.216.34"), "nothing opened");
	CHECK(srv_queries == sent_before + 1, "went upstream once");

	printf("[cache hit still learns]\n");
	sent_before = srv_queries;
	r = query(10104, "api.example.com", 1, 2000);
	CHECK(r.got && r.rcode == 0, "answered from cache");
	CHECK(srv_queries == sent_before, "no upstream query");
	v = row4(10104, "93.184.216.35");
	CHECK(v && v->rule_id == host_rule_id("com.test.denyhost", "example.com"),
	      "learned for the second app under its own rule");

	printf("[deny / kill / bad names]\n");
	r = query(10104, "ads.example.com", 1, 1000);
	CHECK(r.got && r.rcode == 5, "exact deny beats suffix allow (rcode %u)", r.rcode);
	CHECK(!row4(10104, "198.51.100.7"), "nothing learned for denied name");
	r = query(10103, "example.com", 1, 1000);
	CHECK(r.got && r.rcode == 5, "killed app refused");
	r = query(10101, "bad\"name.example.com", 1, 300);
	CHECK(!r.got, "unsafe name dropped");

	printf("[static ip rule beats learned]\n");
	r = query(10101, "blocked.example.com", 1, 2000);
	v = row4(10101, "203.0.113.5");
	CHECK(r.got && v && v->action == NG_ACT_DENY, "deny row kept");

	printf("[system bucket]\n");
	r = query(1000, "time.android.com", 1, 2000);
	v = row4(1000, "216.239.35.0");
	CHECK(r.got && v && v->action == NG_ACT_ALLOW, "system host rule learned for uid 1000");
	r = query(1000, "example.com", 1, 2000);
	CHECK(r.got && r.rcode == 0 && !row4(1000, "93.184.216.34"), "system: open, nothing learned");

	printf("[AAAA]\n");
	r = query(10101, "v6.example.com", 28, 2000);
	CHECK(r.got && r.an == 1 && row6(10101, "2001:db8::1"), "pol6 row learned");

	printf("[TCP]\n");
	{
		int c = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in g = { .sin_family = AF_INET, .sin_port = htons(gate_port) };
		inet_pton(AF_INET, "127.0.0.1", &g.sin_addr);
		struct sockaddr_in me = { .sin_family = AF_INET };
		inet_pton(AF_INET, "127.0.0.1", &me.sin_addr);
		bind(c, (void *)&me, sizeof me);
		socklen_t ml = sizeof me;
		getsockname(c, (void *)&me, &ml);
		map_port(ntohs(me.sin_port), 10106);
		connect(c, (void *)&g, sizeof g);
		uint8_t q[300], fr[302];
		size_t ql = build_query(q, "ads.example.com", 1, 0x1234);
		fr[0] = (uint8_t)(ql >> 8);
		fr[1] = (uint8_t)ql;
		memcpy(fr + 2, q, ql);
		send(c, fr, ql + 2, 0);
		uint8_t rb[1500];
		ssize_t got = 0;
		long long until = now_ms() + 2000;
		while (now_ms() < until && got <= 0) {
			pump_once(c, 20);
			struct pollfd pf = { .fd = c, .events = POLLIN };
			if (poll(&pf, 1, 0) > 0)
				got = recv(c, rb, sizeof rb, 0);
		}
		CHECK(got > 14 && ((rb[0] << 8) | rb[1]) == got - 2 && (rb[5] & 0x0f) == 0,
		      "tcp answer framed (%zd)", got);
		close(c);
	}

	printf("[retro-apply on rules.add]\n");
	char *js = api("rules.add",
	               "{\"pkg\":\"com.test.other\",\"host\":\"example.com\",\"action\":\"allow\"}",
	               "rules_add");
	long rid = jnum_of(js, "rule_id");
	long applied = jnum_of(js, "applied");
	CHECK(strstr(js, "\"ok\":true") && rid > 7, "rule added (%s)", js);
	CHECK(applied >= 2, "applied to known addresses (%ld)", applied);
	CHECK(row4(10102, "93.184.216.34") && row4(10102, "93.184.216.35"),
	      "both example.com and api.example.com addresses open");
	free(js);
	char body[256];
	snprintf(body, sizeof body, "{\"rule_id\":%ld,\"enabled\":false}", rid);
	free(api("rules.set", body, NULL));
	CHECK(!row4(10102, "93.184.216.34"), "disabled rule revokes rows");
	snprintf(body, sizeof body, "{\"rule_id\":%ld,\"enabled\":true}", rid);
	free(api("rules.set", body, NULL));
	CHECK(row4(10102, "93.184.216.34") != NULL, "re-enabled rule restores rows");
	js = api("rules.add",
	         "{\"pkg\":\"com.test.other\",\"host\":\"EXAMPLE.com\",\"action\":\"allow\"}", NULL);
	CHECK(jnum_of(js, "rule_id") == rid, "duplicate rule updates in place");
	free(js);
	snprintf(body, sizeof body, "{\"rule_id\":%ld}", rid);
	free(api("rules.del", body, NULL));
	CHECK(!row4(10102, "93.184.216.34") && !row4(10102, "93.184.216.35"),
	      "deleted rule revokes rows");

	printf("[retro respects more specific rules]\n");
	{
		/* ads.example.com sits in the shared cache (TCP query above) */
		js = api("rules.add", "{\"pkg\":\"com.test.other\",\"host\":\"=ads.example.com\","
		                      "\"action\":\"deny\"}", NULL);
		long rdeny = jnum_of(js, "rule_id");
		CHECK(rdeny > 0 && jnum_of(js, "applied") == 0, "deny rule opens nothing (%s)", js);
		free(js);
		js = api("rules.add", "{\"pkg\":\"com.test.other\",\"host\":\"example.com\","
		                      "\"action\":\"allow\"}", NULL);
		long rallow = jnum_of(js, "rule_id");
		free(js);
		CHECK(row4(10102, "93.184.216.34") != NULL, "allowed name opened");
		CHECK(!row4(10102, "198.51.100.7"), "exact deny keeps its address shut");
		snprintf(body, sizeof body, "{\"rule_id\":%ld}", rallow);
		free(api("rules.del", body, NULL));
		snprintf(body, sizeof body, "{\"rule_id\":%ld}", rdeny);
		free(api("rules.del", body, NULL));
	}

	printf("[retro for the system bucket]\n");
	{
		/* uid 1000 resolved example.com earlier (open, not learned) */
		CHECK(!row4(1000, "93.184.216.34"), "not open before the rule");
		js = api("rules.add", "{\"pkg\":\"system\",\"host\":\"=example.com\","
		                      "\"action\":\"allow\"}", NULL);
		long rs = jnum_of(js, "rule_id");
		CHECK(jnum_of(js, "applied") >= 1, "bucket rule retro-applied (%s)", js);
		free(js);
		v = row4(1000, "93.184.216.34");
		CHECK(v && v->action == NG_ACT_ALLOW && v->rule_id == (uint32_t)rs,
		      "opened for the uid that resolved it");
		struct ng_verdict *a1 = row4(10101, "93.184.216.34");
		CHECK(!row4(10102, "93.184.216.34") && (!a1 || a1->rule_id != (uint32_t)rs),
		      "app uids untouched by the bucket rule");
		snprintf(body, sizeof body, "{\"rule_id\":%ld}", rs);
		free(api("rules.del", body, NULL));
		CHECK(!row4(1000, "93.184.216.34"), "bucket rule removal revokes");
	}

	js = api("rules.add", "{\"pkg\":\"system\",\"dest\":\"192.0.2.1\",\"action\":\"allow\"}", NULL);
	CHECK(strstr(js, "need a uid") != NULL, "system address rule rejected (%s)", js);
	free(js);

	printf("[ask prompt]\n");
	{
		int c = cli_open(10105);
		cli_send(c, "example.com", 1);
		reply none = cli_wait(c, 300);
		CHECK(!none.got, "held while asking");
		js = api("prompts", NULL, "prompts");
		long pid = jnum_of(js, "id");
		CHECK(pid > 0 && strstr(js, "com.test.ask"), "prompt listed (%s)", js);
		free(js);
		snprintf(body, sizeof body,
		         "{\"id\":%ld,\"decision\":\"allow\",\"remember\":\"host\"}", pid);
		js = api("prompts.answer", body, "prompt_answer");
		CHECK(strstr(js, "\"ok\":true"), "answered (%s)", js);
		free(js);
		r = cli_wait(c, 2000);
		CHECK(r.got && r.rcode == 0, "held query answered after allow");
		CHECK(row4(10105, "93.184.216.34") != NULL, "learned under the new rule");
		CHECK(host_rule_id("com.test.ask", "=example.com") != 0, "exact host rule saved");
		close(c);
	}
	{
		int c = cli_open(10105);
		cli_send(c, "ads.example.com", 1);
		cli_wait(c, 200);
		js = api("prompts", NULL, NULL);
		long pid = jnum_of(js, "id");
		free(js);
		snprintf(body, sizeof body,
		         "{\"id\":%ld,\"decision\":\"deny\",\"remember\":\"once\"}", pid);
		free(api("prompts.answer", body, NULL));
		r = cli_wait(c, 1000);
		CHECK(r.got && r.rcode == 5, "deny once -> REFUSED");
		CHECK(host_rule_id("com.test.ask", "=ads.example.com") == 0, "no rule for once");
		close(c);
	}

	printf("[monitor mode]\n");
	free(api("mode", "{\"mode\":\"monitor\"}", NULL));
	r = query(10103, "example.com", 1, 1000);
	CHECK(r.got && r.rcode == 0, "monitor: killed app still resolves");
	free(api("mode", "{\"mode\":\"enforce\"}", NULL));
	fl = fake_bp_ptr("flags", &z);
	CHECK(fl && fl->mode == NG_MODE_ENFORCE, "back to enforce");

	printf("[upstream timeout]\n");
	r = query(10106, "silent.example.com", 1, 7000);
	CHECK(r.got && r.rcode == 2, "SERVFAIL after retries (got=%d rcode=%u)", r.got, r.rcode);

	printf("[hits and one-shot budgets]\n");
	{
		uint32_t id7 = 7;
		uint64_t h = 3;
		bp_update("rhits", &id7, &h);
		bp_harvest_hits();
		host_rule *hr = pol_find_host(7, NULL);
		CHECK(hr && hr->hits == 3, "hits harvested (%u)", hr ? hr->hits : 0);
		free(api("rules.set", "{\"rule_id\":7,\"once_hits\":2}", NULL));
		h = 6;
		bp_update("rhits", &id7, &h);
		bp_harvest_hits();
		CHECK(hr && !hr->enabled, "budget exhausted -> disabled");
		CHECK(pol_take_dirty(), "plane marked dirty");
		pol_apply_bpf();
		CHECK(!row4(10101, "93.184.216.35"), "rows of the disabled rule revoked");
		free(api("rules.set", "{\"rule_id\":7,\"enabled\":true,\"once_hits\":0}", NULL));
		CHECK(row4(10101, "93.184.216.35") != NULL, "restored");
	}

	printf("[temporary rules expire]\n");
	{
		char b2[256];
		snprintf(b2, sizeof b2,
		         "{\"pkg\":\"com.test.other\",\"dest\":\"192.0.2.9\",\"action\":\"allow\","
		         "\"expires_ms\":%lld}", now_ms() + 50);
		free(api("rules.add", b2, NULL));
		CHECK(row4(10102, "192.0.2.9") != NULL, "temp ip rule installed");
		usleep(100000);
		pol_sweep();
		CHECK(!row4(10102, "192.0.2.9"), "swept after expiry");
	}

	printf("[API views]\n");
	free(api("status", NULL, "status"));
	free(api("rules", NULL, "rules"));
	free(api("packages", NULL, "packages"));
	free(api("monitor", "{\"limit\":50}", "monitor"));
	free(api("monitor", "since=0&limit=5", "monitor_legacy"));
	free(api("monitor.agg", "{}", "monitor_agg"));
	free(api("stats", NULL, "stats"));
	free(api("learned", "{\"pkg\":\"com.test.allowed\"}", "learned"));
	js = api("apps.list", "{\"q\":\"test\"}", "apps_list");
	CHECK(strstr(js, "\"pkg\":\"com.test.killed\"") && strstr(js, "\"mode\":\"kill\""),
	      "apps.list shows modes");
	free(js);
	js = api("apps.list", "{}", "apps_list_all");
	CHECK(strstr(js, "\"pkg\":\"uid:1000\"") && strstr(js, "\"pkg\":\"system\""),
	      "apps.list has uid-only entries and the system bucket");
	free(js);
	js = api("app.get", "{\"pkg\":\"com.test.allowed\"}", "app_get");
	CHECK(strstr(js, "\"dest\":\"api.example.com\"") &&
	      strstr(js, "\"cover\":{\"by\":\"host\",\"rule_id\":7"),
	      "app.get: history with covering rule");
	CHECK(strstr(js, "\"ip\":\"93.184.216.35\""), "app.get: learned rows");
	free(js);
	js = api("app.get", "{\"uid\":1000}", "app_get_uid");
	CHECK(strstr(js, "\"pkg\":\"uid:1000\""), "app.get by uid");
	free(js);
	js = api("app.get", "{\"pkg\":\"system\"}", "app_get_system");
	CHECK(strstr(js, "\"uid\":-1") && strstr(js, "\"dest\":\"time.android.com\",\"uid\":1000"),
	      "system bucket aggregates privileged uids");
	CHECK(strstr(js, "\"ip\":\"216.239.35.0\"") && !strstr(js, "\"uid\":10101"),
	      "system bucket: own learned rows only");
	free(js);
	js = api("apps.list", "{\"q\":\"com.test.shared\"}", NULL);
	CHECK(strstr(js, "\"uid\":10101") && strstr(js, "\"shared\":1"), "shared uid reported (%s)", js);
	free(js);
	js = api("apps.list", "{\"q\":\"system\"}", NULL);
	CHECK(strstr(js, "\"pkg\":\"system\"") && strstr(js, "\"last_ms\":"),
	      "system row carries totals (%s)", js);
	free(js);
	js = api("monitor", "{\"pkg\":\"system\",\"limit\":100}", NULL);
	CHECK(strstr(js, "\"uid\":1000") && !strstr(js, "\"uid\":101"),
	      "monitor filter by the system bucket");
	free(js);
	js = api("app.mode", "{\"pkg\":\"com.test.other\",\"mode\":\"allow\"}", NULL);
	u = 10102;
	ua = fake_bp_ptr("uid_action", &u);
	CHECK(ua && ua->action == NG_ACT_ALLOW, "app.mode allow");
	free(js);
	free(api("app.mode", "{\"pkg\":\"com.test.other\",\"mode\":\"default\"}", NULL));
	js = api("app.mode", "{\"pkg\":\"system\",\"mode\":\"kill\"}", NULL);
	CHECK(strstr(js, "mode allow or deny") != NULL, "system bucket: kill refused (%s)", js);
	free(js);
	CHECK(!fake_bp_ptr("uid_action", &u), "app.mode default removes the row");
	printf("[apply has no gap]\n");
	{
		size_t rows = fake_bp_count("pol4");
		long d0 = fake_bp_deletes("pol4");
		free(api("app.mode", "{\"pkg\":\"com.test.other\",\"mode\":\"deny\"}", NULL));
		CHECK(fake_bp_deletes("pol4") == d0 && fake_bp_count("pol4") == rows,
		      "an unrelated edit deletes no pol4 row (%ld deletes)", fake_bp_deletes("pol4") - d0);
		d0 = fake_bp_deletes("uid_action");
		free(api("app.mode", "{\"pkg\":\"com.test.other\",\"mode\":\"default\"}", NULL));
		CHECK(fake_bp_deletes("uid_action") == d0 + 1, "only the dropped mode row is deleted");
		u = 10103;
		ua = fake_bp_ptr("uid_action", &u);
		CHECK(ua && ua->action == NG_ACT_KILL, "other rows intact");
	}
	js = api("nope", NULL, NULL);
	CHECK(strstr(js, "unknown method") != NULL, "unknown method");
	free(js);

	printf("[persistence]\n");
	hist_save(hist_path);
	int rows = hist_count();
	hist_clear(NG_UID_NONE);
	CHECK(hist_count() == 0, "cleared");
	hist_load(hist_path);
	CHECK(hist_count() == rows && rows > 5, "history round trip (%d)", rows);
	pol_save(pol_path);
	CHECK(pol_load(pol_path) == 0 && host_rule_id("com.test.allowed", "example.com") == 7,
	      "policy round trip keeps ids");
	js = api("hist.clear", "{\"pkg\":\"system\"}", NULL);
	CHECK(strstr(js, "\"ok\":true") && hist_count() < rows && hist_count() > 0,
	      "hist.clear system drops only privileged uids (%d of %d)", hist_count(), rows);
	free(js);
	js = api("app.get", "{\"pkg\":\"system\"}", NULL);
	CHECK(strstr(js, "\"dests\":[]"), "system history empty");
	free(js);
	js = api("app.get", "{\"pkg\":\"com.test.allowed\"}", NULL);
	CHECK(strstr(js, "\"dest\":\"api.example.com\""), "app history kept");
	free(js);

	printf("[ipv6 literals]\n");
	{
		uint8_t a6[16], w6[16];
		const char *ok6[] = { "2001:db8::1", "2001:db8:1::", "::1", "fe80::", "[2001:db8::5]",
		                      "2001:db8:0:0:0:0:0:7", "::ffff:192.0.2.1" };
		for (size_t i = 0; i < sizeof ok6 / sizeof ok6[0]; i++) {
			const char *t = ok6[i];
			char plain[64];
			snprintf(plain, sizeof plain, "%s", t[0] == '[' ? t + 1 : t);
			char *br = strchr(plain, ']');
			if (br)
				*br = 0;
			inet_pton(AF_INET6, plain, w6);
			CHECK(!str2ip6(t, a6) && !memcmp(a6, w6, 16), "str2ip6 %s", t);
		}
		CHECK(str2ip6("2001:db8::1::2", a6) < 0 && str2ip6("1.2.3.4", a6) < 0 &&
		      str2ip6("", a6) < 0, "str2ip6 rejects bad literals");
	}

	printf("[subnet rules]\n");
	{
		js = api("rules.add", "{\"pkg\":\"com.test.allowed\",\"dest\":\"198.51.100.77/24\","
		                      "\"action\":\"allow\"}", NULL);
		long cid = jnum_of(js, "rule_id");
		CHECK(strstr(js, "\"ok\":true") && cid > 0, "subnet rule added (%s)", js);
		free(js);
		struct ng_lpm4 c = { .prefixlen = 32 + 24, .uid = 10101 };
		inet_pton(AF_INET, "198.51.100.0", c.daddr);
		struct ng_verdict *cv = fake_bp_ptr("cidr4", &c);
		CHECK(cv && cv->action == NG_ACT_ALLOW && cv->rule_id == (uint32_t)cid,
		      "LPM row with the host bits cleared");
		CHECK(!row4(10101, "198.51.100.77"), "no exact row for a subnet");
		uint32_t in4, out4;
		inet_pton(AF_INET, "198.51.100.200", &in4);
		inet_pton(AF_INET, "198.51.101.1", &out4);
		ip_rule *cr = pol_ip_cover(10101, 4, &in4);
		CHECK(cr && cr->rule_id == (uint32_t)cid, "cover: address inside the subnet");
		CHECK(!pol_ip_cover(10101, 4, &out4) && !pol_ip_cover(10102, 4, &in4),
		      "cover: outside / other app");
		js = api("rules.add", "{\"pkg\":\"com.test.allowed\",\"dest\":\"198.51.100.200\","
		                      "\"action\":\"deny\"}", NULL);
		long xid = jnum_of(js, "rule_id");
		free(js);
		cr = pol_ip_cover(10101, 4, &in4);
		CHECK(cr && cr->rule_id == (uint32_t)xid, "cover: exact address beats the subnet");
		snprintf(body, sizeof body, "{\"rule_id\":%ld}", xid);
		free(api("rules.del", body, NULL));

		pol_apply_bpf();
		char *b4 = fw_build(0, 1, 1);
		CHECK(!strstr(b4, "198.51.100."), "xt chain: the subnet allow is left to the match");
		free(b4);
		b4 = fw_build(0, 1, 0);
		CHECK(strstr(b4, "-d 198.51.100.77/24") && strstr(b4, "-j ACCEPT"),
		      "fallback chain keeps the subnet row");
		free(b4);

		js = api("rules.add", "{\"pkg\":\"com.test.allowed\",\"dest\":\"2001:db8:1::/48\","
		                      "\"action\":\"allow\"}", NULL);
		long c6id = jnum_of(js, "rule_id");
		struct ng_lpm6 c6 = { .prefixlen = 32 + 48, .uid = 10101 };
		inet_pton(AF_INET6, "2001:db8:1::", c6.daddr);
		CHECK(fake_bp_ptr("cidr6", &c6) != NULL, "v6 LPM row (%s; %zu rows)", js,
		      fake_bp_count("cidr6"));
		free(js);

		snprintf(body, sizeof body, "{\"rule_id\":%ld,\"enabled\":false}", cid);
		free(api("rules.set", body, NULL));
		CHECK(!fake_bp_ptr("cidr4", &c), "disabled subnet rule leaves the trie");
		snprintf(body, sizeof body, "{\"rule_id\":%ld,\"enabled\":true}", cid);
		free(api("rules.set", body, NULL));
		CHECK(fake_bp_ptr("cidr4", &c) != NULL, "re-enabled subnet rule is back");
		snprintf(body, sizeof body, "{\"rule_id\":%ld}", cid);
		free(api("rules.del", body, NULL));
		snprintf(body, sizeof body, "{\"rule_id\":%ld}", c6id);
		free(api("rules.del", body, NULL));
		CHECK(fake_bp_count("cidr4") == 0 && fake_bp_count("cidr6") == 0,
		      "deleted subnet rules leave no rows");
	}

	printf("[upstream follows the policy]\n");
	{
		int gfd = dns_gate_fd4();
		char *ex = api("rules", NULL, NULL);
		char *u0 = strstr(ex, "\"upstream_dns\": [");
		char *u1 = u0 ? strchr(u0, ']') : NULL;
		CHECK(u0 && u1, "export carries upstream_dns");
		if (u0 && u1) {
			sbuf im;
			sb_init(&im);
			sb_printf(&im, "%.*s\"upstream_dns\": [\"127.0.0.1:%u\", \"127.0.0.1:9\"%s",
			          (int)(u0 - ex), ex, srv_port, u1);
			js = api("rules.import", im.b, NULL);
			CHECK(strstr(js, "\"ok\":true"), "import with new upstreams: %s", js);
			free(js);
			free(im.b);
			js = api("status", NULL, NULL);
			CHECK(strstr(js, "\"upstreams\":2"), "import reopened the upstreams");
			free(js);
			CHECK(dns_gate_fd4() == gfd, "gate kept listening");
			int before = srv_queries;
			r = query(10102, "api.example.com", 1, 3000);
			CHECK(r.got && r.rcode == 0 && srv_queries == before + 1,
			      "cache dropped: answered by the new upstream (%d)", srv_queries - before);
			CHECK(dns_upstream_sync() == 0, "same list again: sockets untouched");

			js = api("rules.import", ex, NULL);
			CHECK(strstr(js, "\"ok\":true"), "re-import the original policy");
			free(js);
			js = api("status", NULL, NULL);
			CHECK(strstr(js, "\"upstreams\":1"), "back to one upstream");
			free(js);
			r = query(10102, "example.com", 1, 3000);
			CHECK(r.got && r.rcode == 0, "lookups still answered");
			js = api("rules.import", "{\"mode\":", NULL);
			CHECK(strstr(js, "\"ok\":false") && dns_upstream_fd(0) >= 0,
			      "a failed import keeps the upstreams");
			free(js);
		}
		free(ex);
	}

	printf("[network DNS (DHCP) upstream]\n");
	{
		static const char dump[] =
			"NetId: 99\n"
			"  No DNS servers defined\n"
			"  Interface names: [dummy0]\n"
			"NetId: 101\n"
			"  DnsEvent subsampling map: 7:110 2:110 0:400 default:8\n"
			"  DNS servers: # IP (total, successes, errors, timeouts, internal errors, RTT avg, last sample)\n"
			"    192.168.21.1 (64, 0, 0, 64, 0, -1ms, 8s)\n"
			"    fe80::1%wlan0 (0, 0, 0, 0, 0, -1ms, 0s)\n"
			"    2001:db8::53 (3, 3, 0, 0, 0, 12ms, 1s)\n"
			"  Interface names: [wlan0]\n"
			"  search domains: psa\n"
			"NetId: 102\n"
			"  DNS servers: # IP (total, successes, errors, timeouts, internal errors, RTT avg, last sample)\n"
			"    10.0.0.53 (1, 1, 0, 0, 0, 30ms, 2s)\n"
			"  Interface names: [rmnet_data0, rmnet_data1]\n";
		char out[NG_MAX_UPSTREAM][64];
		int n = netdns_parse(dump, "wlan0", out, NG_MAX_UPSTREAM);
		CHECK(n == 2 && !strcmp(out[0], "192.168.21.1") && !strcmp(out[1], "2001:db8::53"),
		      "wlan0: v4 + global v6, scoped link-local skipped (%d)", n);
		n = netdns_parse(dump, "rmnet_data1", out, NG_MAX_UPSTREAM);
		CHECK(n == 1 && !strcmp(out[0], "10.0.0.53"), "second interface of a block");
		CHECK(netdns_parse(dump, "dummy0", out, NG_MAX_UPSTREAM) == 0, "network without servers");
		CHECK(netdns_parse(dump, "eth0", out, NG_MAX_UPSTREAM) == -1, "interface not in the resolver");
		CHECK(netdns_parse(dump, "wlan", out, NG_MAX_UPSTREAM) == -1, "no prefix match");

		char body[200];
		js = api("config.set", "{\"upstream_dns\":[\"127.0.0.1:9\"],\"upstream_network\":true}", NULL);
		CHECK(strstr(js, "\"ok\":true"), "config.set upstream_network: %s", js);
		free(js);
		js = api("status", NULL, NULL);
		CHECK(strstr(js, "\"upstream_network\":true,\"source\":\"upstream_dns\"") &&
		      strstr(js, "\"active\":[\"127.0.0.1:9\"]"),
		      "network has no servers yet: the list is the fallback");
		free(js);
		char srv[1][64];
		snprintf(srv[0], sizeof srv[0], "127.0.0.1:%u", srv_port);
		netdns_set_for_test("wlan0", srv, 1);
		js = api("status", NULL, NULL);
		CHECK(strstr(js, "\"source\":\"network\",\"net_iface\":\"wlan0\"") &&
		      strstr(js, "\"upstreams\":1"), "the network's servers in use");
		free(js);
		int before = srv_queries;
		r = query(10102, "api.example.com", 1, 3000);
		CHECK(r.got && r.rcode == 0 && srv_queries == before + 1,
		      "answered by the network's server (%d)", srv_queries - before);

		/* a network just came up: its servers are not known yet */
		{
			netdns_set_for_test("", NULL, 0);
			js = api("config.set", "{\"upstream_network\":false}", NULL);
			free(js);
			snprintf(body, sizeof body, "{\"upstream_dns\":[\"127.0.0.1:%u\"],"
			         "\"upstream_network\":true}", srv_port);
			js = api("config.set", body, NULL); /* the fallback answers this time */
			free(js);
			netdns_set_for_test("wlan0", NULL, 0);
			before = srv_queries;
			int c = cli_open(10102);
			cli_send(c, "example.com", 1);
			r = cli_wait(c, 600);
			CHECK(!r.got && srv_queries == before, "held, the fallback is not asked (%d)",
			      srv_queries - before);
			js = api("status", NULL, NULL);
			CHECK(strstr(js, "\"held\":1,\"pending\":1"), "status counts it");
			free(js);
			netdns_set_for_test("wlan0", srv, 1);
			r = cli_wait(c, 1000);
			CHECK(r.got && r.rcode == 0 && r.an == 1, "answered once the servers are known");
			close(c);

			netdns_set_for_test("wlan0", NULL, 0);
			before = srv_queries;
			long long t = now_ms();
			r = query(10102, "ha.lan", 1, 8000);
			t = now_ms() - t;
			CHECK(srv_queries == before + 1 && t >= 3900 && t < 6000,
			      "after a while the fallback is asked (%lld ms)", t);
			CHECK(r.got && r.rcode == 2, "its \"no such name\" is not passed on (rcode %u)", r.rcode);
			netdns_set_for_test("wlan0", srv, 1);
			before = srv_queries;
			r = query(10102, "ha.lan", 1, 3000);
			CHECK(r.got && r.rcode == 3 && srv_queries == before + 1,
			      "nor cached: the network's server decides (rcode %u)", r.rcode);
			js = api("config.set", "{\"upstream_dns\":[\"127.0.0.1:9\"]}", NULL);
			free(js);
		}
		char *ex = api("rules", NULL, NULL);
		CHECK(strstr(ex, "\"upstream_network\": true") && strstr(ex, "\"upstream_dns\": [\"127.0.0.1:9\"]"),
		      "saved with the policy, the list kept as the fallback");
		free(ex);
		js = api("config.set", "{\"upstream_network\":false}", NULL);
		free(js);
		js = api("status", NULL, NULL);
		CHECK(strstr(js, "\"upstream_network\":false,\"source\":\"upstream_dns\"") &&
		      strstr(js, "\"active\":[\"127.0.0.1:9\"]"), "box off: back to the list");
		free(js);
		netdns_set_for_test("", NULL, 0);
		snprintf(body, sizeof body, "{\"upstream_dns\":[\"127.0.0.1:%u\"]}", srv_port);
		js = api("config.set", body, NULL);
		free(js);
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 0, "original upstream restored");
	}

	printf("[lookups are answered by their own network]\n");
	{
		/* as the phone prints it: Wi-Fi, an IMS network, mobile data */
		static const char dump[] =
			"NetId: 209\n"
			"  DnsEvent subsampling map: 7:110 2:110 0:400 default:8\n"
			"  DNS servers: # IP (total, successes, errors, timeouts, internal errors, RTT avg, last sample)\n"
			"    192.168.21.1 (13, 13, 0, 0, 0, 39ms, 83s)\n"
			"  Interface names: [wlan0]\n"
			"  search domains: psa\n"
			"  Server statistics: (total, RTT avg, {rcode:counts}, last update)\n"
			"    over UDP\n"
			"      192.168.21.1:53 (13, 39ms, [NOERROR:11 NXDOMAIN:2 ], 83s) score{99.6}\n"
			"\n"
			"NetId: 207\n"
			"  No DNS servers defined\n"
			"  Interface names: []\n"
			"\n"
			"NetId: 206\n"
			"  DNS servers: # IP (total, successes, errors, timeouts, internal errors, RTT avg, last sample)\n"
			"    fd00:976a::9 <no data>\n"
			"    fe80::1%rmnet_data6 <no data>\n"
			"    fd00:976a::10 <no data>\n"
			"  Interface names: [rmnet_data6]\n";
		ng_net nn[8];
		int k = netdns_parse_nets(dump, nn, 8);
		CHECK(k == 3 && nn[0].netid == 209 && nn[0].n == 1 && !strcmp(nn[0].srv[0], "192.168.21.1"),
		      "Wi-Fi network and its server (%d)", k);
		CHECK(k == 3 && nn[1].netid == 207 && nn[1].n == 0, "a network without servers is listed");
		CHECK(k == 3 && nn[2].netid == 206 && nn[2].n == 2 && !strcmp(nn[2].srv[0], "fd00:976a::9") &&
		      !strcmp(nn[2].srv[1], "fd00:976a::10"), "mobile network, scoped link-local skipped");
		CHECK(netdns_parse_nets(dump, nn, 2) == 2, "no more networks than there is room for");

		/* The gate takes the mobile network for the default one (it did for
		 * two seconds after Wi-Fi came back): its list is the carrier's. */
		char body[200], car[1][64];
		snprintf(car[0], sizeof car[0], "127.0.0.1:%u", car_port);
		js = api("config.set", "{\"upstream_dns\":[\"127.0.0.1:9\"],\"upstream_network\":true}", NULL);
		free(js);
		netdns_set_for_test("rmnet_data3", car, 1);
		memset(nn, 0, sizeof nn);
		nn[0].netid = 209; /* Wi-Fi: the home resolver */
		nn[0].n = 1;
		snprintf(nn[0].srv[0], sizeof nn[0].srv[0], "127.0.0.1:%u", srv_port);
		nn[1].netid = 206; /* mobile data */
		nn[1].n = 1;
		snprintf(nn[1].srv[0], sizeof nn[1].srv[0], "%s", car[0]);
		nn[2].netid = 207; /* IMS: no servers */
		netdns_nets_for_test(nn, 3);
		js = api("status", NULL, "status_nets");
		snprintf(body, sizeof body, "\"nets\":[{\"netid\":209,\"dns\":[\"127.0.0.1:%u\"]},"
		         "{\"netid\":206,\"dns\":[\"127.0.0.1:%u\"]}]", srv_port, car_port);
		CHECK(strstr(js, body) && strstr(js, "\"net_iface\":\"rmnet_data3\""),
		      "status lists the networks with servers");
		free(js);

		int sb = srv_queries, cb = car_queries;
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 3 && car_queries == cb + 1 && srv_queries == sb,
		      "a lookup without a network: the default list (rcode %u)", r.rcode);
		next_netid = 209;
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 0 && r.an == 1 && srv_queries == sb + 1 && car_queries == cb + 1,
		      "a lookup made on Wi-Fi: Wi-Fi's server, not the carrier's answer (rcode %u)", r.rcode);
		CHECK(was_marked(209), "its upstream socket is marked for that network");
		CHECK(dns_upstream_fd(NG_MAX_UPSTREAM) >= 0, "the network has sockets of its own");
		next_netid = 206;
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 3 && car_queries == cb + 2 && srv_queries == sb + 1,
		      "the same name on mobile data: the carrier says no (rcode %u)", r.rcode);
		next_netid = 209;
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 0 && srv_queries == sb + 1 && car_queries == cb + 2,
		      "back on Wi-Fi: its own cache, the carrier's \"no\" stayed with mobile");
		r = query(10101, "api.example.com", 1, 3000);
		v = row4(10101, "93.184.216.35");
		CHECK(r.got && r.rcode == 0 && v && v->action == NG_ACT_ALLOW && v->rule_id == 7,
		      "host rules learn from a network's own answer");
		next_netid = 207;
		cb = car_queries;
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 3 && car_queries == cb,
		      "a network without servers: the default list (and its cache)");

		/* a network netd has just made: the dump tells its servers */
		next_netid = 300;
		sb = srv_queries;
		cb = car_queries;
		int c = cli_open(10102);
		cli_send(c, "v6.example.com", 28);
		r = cli_wait(c, 400);
		CHECK(!r.got && srv_queries == sb && car_queries == cb,
		      "unknown network: held, nobody is asked");
		nn[2].netid = 300;
		nn[2].n = 1;
		snprintf(nn[2].srv[0], sizeof nn[2].srv[0], "127.0.0.1:%u", srv_port);
		netdns_nets_for_test(nn, 3);
		r = cli_wait(c, 1000);
		CHECK(r.got && r.rcode == 0 && r.an == 1 && srv_queries == sb + 1 && car_queries == cb,
		      "answered by its servers once the dump has them");
		close(c);

		/* a dump begun after the lookup came has no such network */
		next_netid = 301;
		cb = car_queries;
		c = cli_open(10102);
		cli_send(c, "nowhere.example.com", 1);
		r = cli_wait(c, 300);
		CHECK(!r.got && car_queries == cb, "held while the dump is on its way");
		netdns_nets_for_test(nn, 3);
		r = cli_wait(c, 1000);
		CHECK(r.got && r.rcode == 3 && car_queries == cb + 1, "not a network of the resolver: the default list");
		close(c);
		cb = car_queries;
		r = query(10102, "nowhere2.example.com", 1, 600);
		CHECK(r.got && car_queries == cb + 1, "and the next lookup naming it is not held again");

		/* nothing of the network can be sent to from the gate (a VPN's
		 * servers): 255.255.255.255 refuses a socket without SO_BROADCAST */
		nn[2].netid = 400;
		snprintf(nn[2].srv[0], sizeof nn[2].srv[0], "255.255.255.255");
		netdns_nets_for_test(nn, 3);
		next_netid = 400;
		cb = car_queries;
		r = query(10102, "vpn.example.com", 1, 3000);
		CHECK(r.got && r.rcode == 3 && car_queries == cb + 1,
		      "no way to a network's servers: the default list answers (rcode %u)", r.rcode);

		/* the Wi-Fi network is gone: its sockets close */
		int wifi_fd = dns_upstream_fd(NG_MAX_UPSTREAM);
		netdns_nets_for_test(nn + 1, 1); /* mobile data alone */
		js = api("status", NULL, NULL);
		CHECK(!strstr(js, "\"netid\":209") && strstr(js, "\"netid\":206"), "a network that left is forgotten");
		free(js);
		int open_slots = 0;
		for (int i = NG_MAX_UPSTREAM; i < NG_UP_SLOTS; i++)
			open_slots += dns_upstream_fd(i) >= 0;
		CHECK(wifi_fd >= 0 && open_slots == 1, "its sockets are closed (%d left)", open_slots);

		/* box off: every lookup uses the list again */
		next_netid = 206;
		snprintf(body, sizeof body, "{\"upstream_dns\":[\"127.0.0.1:%u\"],\"upstream_network\":false}", srv_port);
		js = api("config.set", body, NULL);
		free(js);
		sb = srv_queries;
		r = query(10102, "example.com", 28, 3000);
		CHECK(r.got && srv_queries == sb + 1, "upstream_network off: the list, whatever the network");
		netdns_nets_for_test(NULL, 0);
		netdns_set_for_test("", NULL, 0);
		open_slots = 0;
		for (int i = NG_MAX_UPSTREAM; i < NG_UP_SLOTS; i++)
			open_slots += dns_upstream_fd(i) >= 0;
		CHECK(open_slots == 0 && dns_upstream_fd(0) >= 0, "only the list's sockets are left");
		next_netid = 0;
		r = query(10102, "example.com", 1, 3000);
		CHECK(r.got && r.rcode == 0, "original upstream restored");
	}

	printf("[network map history]\n");
	{
		g_pol.viz_capture = VIZ_CAP_ALWAYS; /* recording modes: next section */
		viz_set_gate_lookup(test_gate_of_cookie);
		long long T = now_ms() - 60000; /* frames in the past: the API clamps to now */
		long long mono = now_ns();
		const long long S = 1000000000LL;
		struct ng_flow_key ka, kb, kc, kd;
		struct ng_flow va, vb, vc, vd;
		memset(&ka, 0, sizeof ka);
		ka.cookie = 1;
		inet_pton(AF_INET, "93.184.216.34", ka.raddr);
		ka.rport = 443;
		ka.proto = 6;
		ka.fam = 4;
		memset(&va, 0, sizeof va);
		va.uid = 10101;
		va.tx_bytes = 1000;
		va.rx_bytes = 5000;
		va.tx_pkts = 4;
		va.rx_pkts = 6;
		va.first_ns = (uint64_t)(mono - 5 * S);
		va.last_ns = (uint64_t)(mono - S);
		va.lport = 40001;
		va.verdict = NG_FV_ALLOW;
		va.rule_id = 7;
		bp_update("flows", &ka, &va);
		iphost_learn(10101, 4, ka.raddr, "example.com", 60000);
		viz_tick(T);
		js = api("viz", "{\"t0\":1,\"t1\":0}", NULL);
		CHECK(strstr(js, "\"on\":true") && strstr(js, "\"total\":{\"tx\":0,\"rx\":0"),
		      "first read: existing counters are history, not traffic (%s)", js);
		free(js);

		va.tx_bytes = 1500;
		va.rx_bytes = 9000;
		va.tx_pkts = 6;
		va.rx_pkts = 9;
		va.last_ns = (uint64_t)now_ns();
		bp_update("flows", &ka, &va);
		kb = ka;
		kb.cookie = 2;
		inet_pton(AF_INET, "203.0.113.5", kb.raddr);
		memset(&vb, 0, sizeof vb);
		vb.uid = 10104;
		vb.refused = 3;
		vb.verdict = NG_FV_DENY;
		vb.rule_id = 9;
		vb.first_ns = vb.last_ns = (uint64_t)now_ns();
		bp_update("flows", &kb, &vb);
		memset(&kc, 0, sizeof kc);
		kc.cookie = 77;
		inet_pton(AF_INET, "192.0.2.53", kc.raddr);
		kc.rport = 53;
		kc.proto = 17;
		kc.fam = 4;
		memset(&vc, 0, sizeof vc);
		vc.uid = 0;
		vc.tx_bytes = 80;
		vc.rx_bytes = 200;
		vc.tx_pkts = vc.rx_pkts = 1;
		vc.verdict = NG_FV_ALLOW;
		vc.first_ns = vc.last_ns = (uint64_t)now_ns();
		bp_update("flows", &kc, &vc);
		viz_tick(T + 1000);

		char body[256];
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld}", T + 500, T + 1500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"total\":{\"tx\":580,\"rx\":4200,\"drops\":0,\"refused\":3,\"flows\":3"),
		      "second read: deltas (%s)", js);
		CHECK(strstr(js, "\"pkg\":\"com.test.allowed\",\"host\":\"example.com\",\"ip\":\"93.184.216.34\","
		                 "\"fam\":4,\"port\":443,\"lport\":40001,\"proto\":6,\"v\":\"allow\",\"rule\":7,"
		                 "\"gate\":0,\"tx\":500,\"rx\":4000,\"txp\":2,\"rxp\":3"),
		      "flow: app, host learned from DNS, verdict, window bytes");
		CHECK(strstr(js, "\"ttx\":1500,\"trx\":9000"), "flow totals include its history");
		CHECK(strstr(js, "\"ip\":\"203.0.113.5\"") && strstr(js, "\"v\":\"deny\",\"rule\":9") &&
		      strstr(js, "\"refused\":3"), "refused attempts on their own flow");
		CHECK(strstr(js, "\"ip\":\"192.0.2.53\"") && strstr(js, "\"gate\":1"),
		      "the gate's upstream socket is marked");
		CHECK(strstr(js, "\"gate\":{\"tx\":80,\"rx\":200}") && !strstr(js, "{\"uid\":0,"),
		      "gate traffic reported apart, not as an app");
		CHECK(strstr(js, "{\"uid\":10101,\"pkg\":\"com.test.allowed\",\"tx\":500,\"rx\":4000") &&
		      strstr(js, "{\"uid\":10104,\"pkg\":\"com.test.denyhost\",\"tx\":0,\"rx\":0,\"txp\":0,"
		                 "\"rxp\":0,\"drops\":0,\"refused\":3,\"flows\":1"),
		      "per-app sums");
		char *a1 = strstr(js, "\"ip\":\"93.184.216.34\""), *a2 = strstr(js, "\"ip\":\"203.0.113.5\"");
		CHECK(a1 && a2 && a2 < a1, "flows ordered by weight: a refusal weighs 2 kB (6 > 4.5)");
		free(js);
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld,\"limit\":1}", T + 500, T + 1500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"more_flows\":2") && strstr(js, "203.0.113.5") &&
		      !strstr(js, "93.184.216.34"), "flow limit keeps the heaviest");
		free(js);
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld}", T - 500, T + 500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"flows\":[]"), "an earlier window has none of it");
		free(js);
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld,\"pkg\":\"com.test.denyhost\"}",
		         T + 500, T + 1500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "203.0.113.5") && !strstr(js, "93.184.216.34") &&
		      strstr(js, "\"total\":{\"tx\":0,\"rx\":0,\"drops\":0,\"refused\":3,\"flows\":1"),
		      "app filter");
		free(js);

		/* the kernel entry was evicted and recreated: count from zero */
		va.first_ns = (uint64_t)now_ns();
		va.tx_bytes = 100;
		va.rx_bytes = 0;
		va.tx_pkts = 1;
		va.rx_pkts = 0;
		bp_update("flows", &ka, &va);
		/* an entry idle for over a minute leaves the kernel map */
		kd = kc;
		kd.cookie = 78;
		memset(&vd, 0, sizeof vd);
		vd.uid = 10102;
		vd.tx_bytes = 1;
		vd.first_ns = (uint64_t)(now_ns() - 90 * S);
		vd.last_ns = (uint64_t)(now_ns() - 70 * S);
		bp_update("flows", &kd, &vd);
		long dels = fake_bp_deletes("flows");
		viz_tick(T + 2000);
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld}", T + 1500, T + 2500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"total\":{\"tx\":100,\"rx\":0,\"drops\":0,\"refused\":0,\"flows\":1"),
		      "recreated entry counted from zero (%s)", js);
		free(js);
		CHECK(fake_bp_deletes("flows") == dels + 1 && fake_bp_count("flows") == 3,
		      "idle entry deleted from the kernel map");
		js = api("viz", "{\"t0\":-58800}", NULL); /* frames sit at now-60 s .. now-58 s */
		CHECK(strstr(js, "\"total\":{\"tx\":100,"), "relative window (t0 < 0) from the daemon's now");
		free(js);

		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld,\"series\":true}", T + 500, T + 2500);
		js = api("viz", body, "viz_series");
		char *se = strstr(js, "\"series\":{\"t0\":");
		CHECK(se && strstr(se, "\"step\":1000"), "series over the history");
		if (se) {
			char *tx = strstr(se, "\"tx\":[");
			long sum = 0;
			for (char *p = tx ? tx + 6 : NULL; p && *p && *p != ']'; ) {
				sum += strtol(p, &p, 10);
				if (*p == ',')
					p++;
			}
			CHECK(sum == 680, "series tx adds up (%ld)", sum);
		}
		free(js);

		/* lookups: where each answer came from */
		r = query(10102, "example.com", 1, 3000);
		r = query(10104, "ads.example.com", 1, 3000);
		js = api("viz", "{}", NULL);
		CHECK(strstr(js, "\"pkg\":\"com.test.denyhost\",\"q\":\"ads.example.com\",\"qtype\":1,"
		                 "\"v\":\"refuse\",\"via\":\"refused\",\"server\":\"\",\"rcode\":5"),
		      "refused lookup: by the policy (%s)", js);
		CHECK(strstr(js, "\"q\":\"example.com\",\"qtype\":1,\"v\":\"open\",\"via\":\"") &&
		      strstr(js, "\"addrs\":[\"93.184.216.34\"]"), "answered lookup with its address");
		CHECK(strstr(js, "\"dns_blocked\":1"), "blocked lookups counted per app");
		free(js);
		snprintf(body, sizeof body, "{\"upstream_dns\":[\"127.0.0.1:%u\"]}", srv_port);
		js = api("config.set", body, NULL);
		free(js);
		r = query(10102, "v6.example.com", 28, 3000);
		js = api("viz", "{}", NULL);
		snprintf(body, sizeof body, "\"q\":\"v6.example.com\",\"qtype\":28,\"v\":\"open\","
		         "\"via\":\"upstream\",\"server\":\"127.0.0.1:%u\",\"rcode\":0", srv_port);
		CHECK(strstr(js, body) && strstr(js, "\"addrs\":[\"2001:db8::1\"]"),
		      "upstream answer names its server");
		free(js);
		r = query(10102, "v6.example.com", 28, 3000);
		js = api("viz", "{\"series\":true}", "viz_dns");
		CHECK(strstr(js, "\"q\":\"v6.example.com\",\"qtype\":28,\"v\":\"open\",\"via\":\"cache\""),
		      "repeat served from the cache");
		free(js);

		/* retention setting */
		js = api("config.set", "{\"viz_retention_s\":5000}", NULL);
		CHECK(strstr(js, "\"ok\":false"), "retention capped at an hour");
		free(js);
		js = api("config.set", "{\"viz_retention_s\":0}", NULL);
		free(js);
		viz_tick(T + 3000);
		js = api("viz", "{}", NULL);
		CHECK(strstr(js, "\"on\":false,\"retention_s\":0"), "0 turns the map off: %s", js);
		free(js);
		char *ex = api("rules", NULL, NULL);
		CHECK(strstr(ex, "\"viz_retention_s\": 0"), "retention saved with the policy");
		free(ex);
		js = api("config.set", "{\"viz_retention_s\":600}", NULL);
		free(js);
		viz_tick(T + 4000);
		js = api("viz", "{\"t0\":1}", NULL);
		CHECK(strstr(js, "\"on\":true,\"retention_s\":600") && strstr(js, "\"flows\":[]"),
		      "back on, history starts fresh");
		free(js);
		CHECK(viz_check() == 0, "flow table lists consistent (%d)", viz_check());
		viz_set_gate_lookup(NULL);
	}

	printf("[network map recording modes]\n");
	{
		uint32_t z = 0;
		struct ng_flags *fl;
		js = api("config.set", "{\"viz_capture\":\"sometimes\"}", NULL);
		CHECK(strstr(js, "\"ok\":false"), "unknown capture mode refused");
		free(js);
		js = api("config.set", "{\"viz_capture\":\"auto\"}", NULL);
		free(js);
		viz_tick(now_ms() + 2 * VIZ_LINGER_MS); /* nobody looked for two minutes */
		fl = fake_bp_ptr("flags", &z);
		CHECK(!viz_recording() && fl && !fl->acct, "auto: no counting while the map is closed");
		r = query(10102, "closed.example.com", 1, 3000);
		js = api("viz", "{}", NULL);
		CHECK(strstr(js, "\"capture\":\"auto\",\"recording\":true"),
		      "opening the map starts recording (%s)", js);
		CHECK(!strstr(js, "closed.example.com"), "nothing was recorded while it was closed");
		free(js);
		fl = fake_bp_ptr("flags", &z);
		CHECK(viz_recording() && fl && fl->acct == 1, "flags.acct = 1 while recording");
		r = query(10102, "open.example.com", 1, 3000);
		js = api("viz", "{}", NULL);
		CHECK(strstr(js, "open.example.com") && strstr(js, "\"spans\":[["),
		      "lookups recorded while open, recorded spans listed");
		free(js);
		pol_apply_bpf(); /* a policy rebuild rewrites flags */
		fl = fake_bp_ptr("flags", &z);
		CHECK(fl && fl->acct == 1, "a policy rebuild keeps counting on");
		viz_tick(now_ms() + VIZ_LINGER_MS + 1000);
		fl = fake_bp_ptr("flags", &z);
		CHECK(!viz_recording() && fl && !fl->acct, "auto: stops a minute after the last look");
		js = api("config.set", "{\"viz_capture\":\"always\"}", NULL);
		free(js);
		viz_tick(now_ms() + 3 * VIZ_LINGER_MS);
		fl = fake_bp_ptr("flags", &z);
		CHECK(viz_recording() && fl && fl->acct == 1, "always: records with nobody looking");
		char *ex = api("rules", NULL, NULL);
		CHECK(strstr(ex, "\"viz_capture\": \"always\""), "mode saved with the policy");
		free(ex);
		js = api("config.set", "{\"viz_capture\":\"off\"}", NULL);
		free(js);
		viz_tick(now_ms());
		js = api("viz", "{}", NULL);
		fl = fake_bp_ptr("flags", &z);
		CHECK(!viz_recording() && fl && !fl->acct && strstr(js, "\"on\":false") &&
		      strstr(js, "\"capture\":\"off\""), "off: looking does not record (%s)", js);
		free(js);
	}

	printf("[network map: full tables]\n");
	{
		g_pol.viz_capture = VIZ_CAP_ALWAYS;
		long long T2 = now_ms() - 120000; /* frames in the past: the API clamps to now */
		viz_tick(T2);
		struct ng_flow_key k;
		struct ng_flow v;
		/* three reads of fresh flows: 8192 + 8192 fill the 16384 slots,
		 * 4096 more must push out the 4096 quietest */
		for (int round = 0; round < 3; round++) {
			fake_bp_clear("flows");
			int n = round < 2 ? NG_FLOW_MAX : NG_FLOW_MAX / 2;
			for (int i = 0; i < n; i++) {
				memset(&k, 0, sizeof k);
				k.cookie = (uint64_t)(round + 1) * 100000 + (uint64_t)i;
				k.raddr[0] = 10; k.raddr[1] = (uint8_t)round; k.raddr[2] = (uint8_t)(i >> 8); k.raddr[3] = (uint8_t)i;
				k.rport = 443; k.proto = 6; k.fam = 4;
				memset(&v, 0, sizeof v);
				v.uid = 10101;
				v.tx_bytes = 100;
				v.tx_pkts = 1;
				v.first_ns = v.last_ns = (uint64_t)now_ns();
				fake_bp_append("flows", &k, &v);
			}
			viz_tick(T2 + 1000 * (round + 1));
			CHECK(viz_check() == 0, "lists consistent after read %d (%d)", round + 1, viz_check());
		}
		char body[256];
		js = api("viz", "{\"t0\":1,\"limit\":1}", NULL);
		CHECK(strstr(js, "\"flows_kept\":16384"), "table full, never over (%.120s)", js);
		free(js);
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld,\"limit\":1}", T2 + 2500, T2 + 3500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"flows\":4096,"), "the newest flows are in (%s)", strstr(js, "\"total\"") ? strstr(js, "\"total\"") : js);
		free(js);
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld,\"limit\":1}", T2 + 500, T2 + 1500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"flows\":4096,"), "half of the first read was pushed out (%.200s)", js);
		free(js);

		/* kernel without batch map ops: the walk gives the same */
		fake_no_batch = 1;
		fake_bp_clear("flows");
		for (int i = 0; i < 10; i++) {
			memset(&k, 0, sizeof k);
			k.cookie = 900000 + (uint64_t)i;
			k.raddr[0] = 10; k.raddr[1] = 9; k.raddr[3] = (uint8_t)i;
			k.rport = 443; k.proto = 6; k.fam = 4;
			memset(&v, 0, sizeof v);
			v.uid = 10101;
			v.tx_bytes = 7;
			v.first_ns = v.last_ns = (uint64_t)now_ns();
			fake_bp_append("flows", &k, &v);
		}
		viz_tick(T2 + 4000);
		fake_no_batch = 0;
		snprintf(body, sizeof body, "{\"t0\":%lld,\"t1\":%lld,\"limit\":1}", T2 + 3500, T2 + 4500);
		js = api("viz", body, NULL);
		CHECK(strstr(js, "\"total\":{\"tx\":70,\"rx\":0,\"drops\":0,\"refused\":0,\"flows\":10"),
		      "fallback walk without batch ops (%.200s)", js);
		free(js);
		CHECK(viz_check() == 0, "lists consistent after the walk");

		/* everything ages out: the sweep empties the table from its quiet end */
		js = api("config.set", "{\"viz_retention_s\":60}", NULL);
		free(js);
		fake_bp_clear("flows");
		viz_tick(T2 + 200000);
		viz_tick(T2 + 200000 + 10000);
		js = api("viz", "{\"t0\":1,\"limit\":1}", NULL);
		CHECK(strstr(js, "\"flows_kept\":0,"), "aged-out flows swept (%.160s)", js);
		free(js);
		CHECK(viz_check() == 0, "lists consistent after the sweep");
		js = api("config.set", "{\"viz_retention_s\":600,\"viz_capture\":\"auto\"}", NULL);
		free(js);
	}

	printf("[DD chain]\n");
	pol_apply_bpf();
	char *b = fw_build(0, 1, 1);
	CHECK(strstr(b, "-m bpf --object-pinned " NG_XT4_PIN " -j ACCEPT"), "xt match line");
	char *kill = strstr(b, "--uid-owner 10103 -j DROP");
	char *est = strstr(b, "ESTABLISHED");
	CHECK(kill && est && kill < est, "kill row precedes ESTABLISHED");
	CHECK(strstr(b, "--uid-owner 10101 -d 203.0.113.5/32 -j DROP"), "deny row");
	CHECK(strstr(b, "-A DD -j DROP\nCOMMIT"), "enforce tail");
	free(b);
	b = fw_build(0, 0, 0);
	CHECK(!strstr(b, "-m bpf") && strstr(b, "--uid-owner 10106 -j ACCEPT") &&
	      strstr(b, "-A DD -j RETURN"), "fallback rows + monitor tail");
	free(b);
	b = fw_build(1, 1, 1);
	CHECK(strstr(b, NG_XT6_PIN) && strstr(b, "-p 58 -j ACCEPT"), "v6 chain");
	free(b);
	CHECK(fw_rebuild(1) == 0 && strstr(last_blob4, "-m bpf"), "rebuild uses xt");
	fw_reject_xt = 1;
	CHECK(fw_rebuild(1) == 0 && !strstr(last_blob4, "-m bpf"), "xt rejected -> fallback");
	js = api("status", NULL, NULL);
	CHECK(strstr(js, "\"xt_bpf\":false"), "status reports fallback");
	free(js);

	test_abx_pin();
	test_abx_strict();
	test_prop_pin();
	test_persist();
	test_stop_daemon();

	dns_gate_stop();
	printf("%d checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
