/* UI preview backend: the real policy/plane/dns/history/route code with
 * in-memory BPF maps, seeded with a plausible app population, answering
 * api_route() over stdin/stdout so serve.py can put the WebUI on top.
 *
 * Protocol (both directions): "<len>\n<bytes>". A request is
 * "<method>\n<body>". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include "ng.h"
#include "fake_bp.h"

extern int ng_quiet;

static int fake_sh(const char *cmd, const char *input, char *out, size_t on)
{
	if (out && on)
		out[0] = 0;
	if (strstr(cmd, "-S OUTPUT") && out)
		snprintf(out, on, "-A OUTPUT -j DD\n");
	return 0;
}

static void dns(uint32_t uid, const char *name, int verdict, uint32_t rid,
                const char *ip)
{
	uint32_t a;
	mon_push_dns(uid, name, 1, verdict, rid, NULL, 0);
	if (ip && inet_pton(AF_INET, ip, &a) == 1) {
		iphost_learn(uid, 4, &a, name, 3600 * 1000LL);
		if (verdict == NG_DNS_LEARN)
			plane_learn(uid, 4, &a, rid, 300, name);
	}
}

static void conn(uint32_t uid, const char *ip, uint16_t port, int allowed,
                 uint32_t rid, const char *comm)
{
	struct ng_event e;
	memset(&e, 0, sizeof e);
	e.ts_ns = (uint64_t)now_ns();
	e.uid = uid;
	e.reason = allowed ? NG_EV_ALLOW : NG_EV_DENY;
	e.fam = 4;
	e.proto = 6;
	e.dport = port;
	e.rule_id = rid;
	inet_pton(AF_INET, ip, &e.daddr4);
	snprintf(e.comm, sizeof e.comm, "%s", comm);
	mon_push(&e);
}

static uint32_t rule_of(const char *pkg, const char *pat)
{
	app_rule *a = pol_app_find(pkg);
	for (int i = 0; a && i < a->nhosts; i++)
		if (!strcmp(a->hosts[i].pattern, pat))
			return a->hosts[i].rule_id;
	return 0;
}

static void seed(void)
{
	uint32_t rw = rule_of("com.example.weather", "=api.weather.example");
	uint32_t rt = rule_of("system", "time.android.com");
	dns(10121, "api.weather.example", NG_DNS_LEARN, rw, "198.51.100.20");
	conn(10121, "198.51.100.20", 443, 1, rw, "weather");
	dns(10121, "tiles.weather.example", NG_DNS_REFUSE, 0, NULL);
	dns(10121, "ads.tracker.example", NG_DNS_REFUSE, 0, NULL);
	dns(10121, "cdn.weather.example", NG_DNS_OPEN, 0, "198.51.100.21");
	conn(10121, "198.51.100.21", 443, 0, 0, "weather");
	conn(10121, "198.51.100.21", 443, 0, 0, "weather");
	conn(10121, "192.0.2.77", 5228, 0, 0, "weather");
	dns(10120, "search.browser.example", NG_DNS_OPEN, 0, "203.0.113.10");
	conn(10120, "203.0.113.10", 443, 0, 0, "browser");
	dns(10120, "sync.browser.example", NG_DNS_OPEN, 0, "203.0.113.11");
	conn(10120, "203.0.113.11", 443, 0, 0, "browser");
	dns(10122, "chat.example", NG_DNS_APP, 0, "203.0.113.30");
	conn(10122, "203.0.113.30", 443, 1, 0, "chat");
	dns(10124, "api.bank.example", NG_DNS_REFUSE, 0, NULL);
	dns(1000, "time.android.com", NG_DNS_LEARN, rt, "216.239.35.0");
	dns(1000, "connectivitycheck.gstatic.com", NG_DNS_OPEN, 0, "192.0.2.204");
	conn(1000, "192.0.2.204", 443, 0, 0, "system_server");
	dns(0, "update.vendor.example", NG_DNS_OPEN, 0, "192.0.2.50");
	conn(0, "192.0.2.50", 443, 0, 0, "updater");
	conn(10077, "192.0.2.99", 8883, 0, 0, "mqtt");
	uint32_t pid;
	prompt_new(10123, "sync.notes.example", "A", &pid);
}

static void put(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	if (f) {
		fputs(text, f);
		fclose(f);
	}
}

/* the browser app is on screen and asks for more than a notification can
 * list; the user presses Details in it (the key does not matter for that) */
static void details(sbuf *o)
{
	mkdir(NG_PROC, 0700);
	mkdir(NG_PROC "/7", 0700);
	put(NG_PROC "/7/oom_score_adj", "0\n");
	put(NG_PROC "/7/status", "Name:\tbrowser\nUid:\t10120\t10120\t10120\t10120\n");
	put(NG_TOPAPP, "7\n");
	for (int i = 1; i <= 13; i++) {
		char h[64], ip[32];
		snprintf(h, sizeof h, "cdn%d.static-assets.shop.example", i);
		snprintf(ip, sizeof ip, "203.0.113.%d", 100 + i);
		dns(10120, h, NG_DNS_OPEN, 0, ip);
		conn(10120, ip, 443, 0, 0, "browser");
	}
	conn(10120, "192.0.2.200", 5228, 0, 0, "browser");
	mkdir(NG_ANSWERS, 0700);
	put(NG_ANSWERS "/00000000-10120-1f.details", "");
	comp_on_event();
	sb_puts(o, "{\"ok\":true}");
}

static int rd_frame(char **out, size_t *len)
{
	size_t n;
	if (scanf("%zu", &n) != 1 || getchar() != '\n' || n > (8u << 20))
		return -1;
	char *b = malloc(n + 1);
	if (!b || fread(b, 1, n, stdin) != n)
		return -1;
	b[n] = 0;
	*out = b;
	*len = n;
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: uiserve <policy.json>\n");
		return 2;
	}
	ng_quiet = 1;
	fw_sh = fake_sh;
	g_d.policy_path = argv[1];
	g_d.no_radio = 1;
	g_d.start_ms = now_ms() - 3723000;
	g_d.attach_mask = 31;
	if (getenv("UI_BOOT_EARLY")) { /* the Magisk boot: no settings shadow */
		g_d.boot_early = 1;
		snprintf(g_d.root, sizeof g_d.root, "magisk");
	}
	if (pol_load(argv[1]) < 0) {
		fprintf(stderr, "policy load failed\n");
		return 1;
	}
	pol_apply_bpf();
	fw_rebuild(1);
	seed();
	comp_init();
	char *req;
	size_t len;
	while (rd_frame(&req, &len) == 0) {
		char *body = strchr(req, '\n');
		if (body)
			*body++ = 0;
		else
			body = req + len;
		sbuf o;
		sb_init(&o);
		if (!strcmp(req, "test.details"))
			details(&o);
		else
			api_route(req, body, strlen(body), &o);
		if (pol_take_dirty())
			pol_apply_bpf();
		printf("%zu\n", o.len);
		fwrite(o.b ? o.b : "", 1, o.len, stdout);
		fflush(stdout);
		sb_free(&o);
		free(req);
	}
	return 0;
}
