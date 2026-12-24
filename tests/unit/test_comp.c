/* test_comp.c — host tests for comp.c: which refused addresses become a
 * question, what is sent to the companion app, and what its answers do.
 *
 * Real policy/plane/dns/mon/route code over fake BPF maps. The app is a shell
 * script ($OUT/content) that logs its arguments the way the phone's `content`
 * receives them, i.e. after a real shell parsed the command line. */
#include "ng.h"
#include "fake_bp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/stat.h>

extern int ng_quiet;
static int fails, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; \
	printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
	printf("\n"); } } while (0)

#define WEATHER 10121 /* no mode: follows the deny default */
#define CHAT    10122 /* allow */
#define NOTES   10123 /* ask */
#define BANK    10124 /* kill */
#define CAMERA  10125
#define BROWSER 10120

static const char *OUTDIR;
static char logbuf[1 << 16];
static long long skew; /* lets the tests jump over the pauses in comp.c */

static char *P(const char *n)
{
	static char b[4][512];
	static int i;
	char *p = b[i = (i + 1) % 4];
	snprintf(p, 512, "%s/%s", OUTDIR, n);
	return p;
}

static void put(const char *name, const char *text)
{
	FILE *f = fopen(P(name), "w");
	fputs(text, f);
	fclose(f);
}

static int fake_sh(const char *cmd, const char *input, char *out, size_t on)
{
	if (out && on)
		out[0] = 0;
	if (strstr(cmd, "-S OUTPUT") && out)
		snprintf(out, on, "-A OUTPUT -j DD\n");
	return 0;
}

/* who is on screen; the keyboard and system_server share the cgroup */
static void screen(uint32_t uid)
{
	char b[200];
	mkdir(P("proc"), 0700);
	mkdir(P("proc/11"), 0700);
	mkdir(P("proc/22"), 0700);
	mkdir(P("proc/33"), 0700);
	put("proc/11/oom_score_adj", "-900\n");
	put("proc/11/status", "Name:\tsystem_server\nUid:\t1000\t1000\t1000\t1000\n");
	put("proc/22/oom_score_adj", "200\n");
	put("proc/22/status", "Name:\tkeyboard\nUid:\t10125\t10125\t10125\t10125\n");
	put("proc/33/oom_score_adj", "0\n");
	snprintf(b, sizeof b, "Name:\tapp\nUid:\t%u\t%u\t%u\t%u\n", uid, uid, uid, uid);
	put("proc/33/status", b);
	put("top-app", uid ? "11\n22\n33\n" : "11\n22\n");
	usleep(520 * 1000); /* TOP_MS */
}

/* the packet hooks refused a connection; host known from an open lookup */
static void refused(uint32_t uid, const char *host, const char *ip, uint32_t rule)
{
	struct ng_event e;
	memset(&e, 0, sizeof e);
	e.ts_ns = (uint64_t)now_ns();
	e.uid = uid;
	e.reason = NG_EV_DENY;
	e.proto = 6;
	e.dport = 443;
	e.rule_id = rule;
	e.fam = strchr(ip, ':') ? 6 : 4;
	void *a = e.fam == 4 ? (void *)&e.daddr4 : (void *)e.daddr6;
	inet_pton(e.fam == 4 ? AF_INET : AF_INET6, ip, a);
	if (host)
		iphost_learn(uid, e.fam, a, host, 3600000);
	mon_push(&e);
}

static char *api(const char *m, const char *body)
{
	static char *last;
	sbuf o;
	sb_init(&o);
	free(last);
	api_route(m, body ? body : "", body ? strlen(body) : 0, &o);
	return last = o.b ? o.b : strdup("");
}

static int calls(void)
{
	int n = 0;
	FILE *f = fopen(P("content.log"), "r");
	size_t k = f ? fread(logbuf, 1, sizeof logbuf - 1, f) : 0;
	logbuf[k] = 0;
	if (f)
		fclose(f);
	for (char *p = logbuf; (p = strstr(p, "\n----\n")); p++)
		n++;
	return n;
}

/* run the main loop `ms` ahead until `n` more calls arrived; 1 = they did */
static int run(int ms, int n)
{
	remove(P("content.log"));
	skew += ms;
	for (int i = 0; i < (n ? 150 : 12); i++) {
		comp_tick(now_ms() + skew);
		comp_on_event();
		usleep(20 * 1000);
		if (n && calls() >= n)
			break;
	}
	usleep(60 * 1000);
	comp_tick(now_ms() + skew); /* reaps it */
	return calls() == n;
}

static int arg(const char *a)
{
	char b[1024];
	snprintf(b, sizeof b, "\n%s\n", a);
	return strstr(logbuf, b) != NULL;
}

static char *key(void)
{
	static char k[64];
	char *p = strstr(logbuf, "\nkey:s:");
	k[0] = 0;
	if (p)
		sscanf(p, "\nkey:s:%63s", k);
	return k;
}

static void answer(const char *k, const char *decision)
{
	char b[128];
	snprintf(b, sizeof b, "answers/%s.%s", k, decision);
	mkdir(P("answers"), 0700);
	put(b, "");
}

/* 1 allow, 0 deny, -1 no rule */
static int rule(uint32_t uid, const char *host)
{
	enum rule_action a;
	uint32_t id;
	return pol_match_dns(uid, host, &a, &id) ? a == ACT_ALLOW : -1;
}

static int asks(void)
{
	int n = 0;
	for (char *p = api("asks", NULL); (p = strstr(p, "\"dest\"")); p++)
		n++;
	return n;
}

static void reset(void)
{
	comp_clear();
	run(5000, 0);
	run(5000, 0);
	CHECK(asks() == 0, "reset leaves nothing open");
	skew = 0;
}

static void test_who_is_asked(void)
{
	printf("[which refusals become a question]\n");
	screen(BROWSER);
	refused(WEATHER, "bg.weather.example", "198.51.100.1", 0);
	CHECK(asks() == 0, "app in the background: no question");
	refused(CAMERA, "k.example", "198.51.100.9", 0);
	CHECK(asks() == 0, "the keyboard's uid is not the app on screen");
	screen(0);
	refused(BROWSER, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 0, "screen off: nobody is asked");
	screen(CHAT);
	refused(CHAT, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 0, "allow mode");
	screen(BANK);
	refused(BANK, "x.example", "198.51.100.2", 0);
	mon_push_dns(BANK, "y.example", 1, NG_DNS_REFUSE, 0, NULL, 0);
	CHECK(asks() == 0, "kill mode");
	screen(WEATHER);
	refused(WEATHER, "x.example", "198.51.100.2", 77);
	CHECK(asks() == 0, "refused by a rule: decided already");
	refused(WEATHER, "api.weather.example", "198.51.100.3", 0);
	CHECK(asks() == 0, "a rule covers the name (its address just ran out)");
	mon_push_dns(WEATHER, "open.example", 1, NG_DNS_OPEN, 0, NULL, 0);
	CHECK(asks() == 0, "a lookup alone is no access");
	mon_push_dns(WEATHER, "a';touch${IFS}pwned;'.example", 1, NG_DNS_REFUSE, 0, NULL, 0);
	mon_push_dns(WEATHER, "$(id).example", 1, NG_DNS_REFUSE, 0, NULL, 0);
	mon_push_dns(WEATHER, "a,b.example", 1, NG_DNS_REFUSE, 0, NULL, 0);
	CHECK(asks() == 0, "names with shell or list characters never leave the daemon");
	api("app.mode", "{\"pkg\":\"com.example.weather\",\"mode\":\"deny\"}");
	refused(WEATHER, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 0, "\"Allow listed\" set by the user: no questions");
	api("app.mode", "{\"pkg\":\"com.example.weather\",\"mode\":\"default\"}");
	api("mode", "{\"mode\":\"monitor\"}");
	refused(WEATHER, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 0, "monitor mode");
	api("mode", "{\"mode\":\"enforce\"}");
	api("config.set", "{\"notify\":\"ask\"}");
	refused(WEATHER, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 0, "notify=ask: only apps in ask mode");
	CHECK(strstr(api("config.set", "{\"notify\":\"maybe\"}"), "\"ok\":false"), "bad notify value");
	pol_load(g_d.policy_path);
	CHECK(g_pol.notify == NOTIFY_ASK && g_pol.status_card == 0, "notify is saved");
	api("config.set", "{\"notify\":\"all\"}");
	refused(1000, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 0, "system uids");
	refused(WEATHER, "x.example", "198.51.100.2", 0);
	CHECK(asks() == 1, "and this one is a question");
	reset();
}

static void test_show_and_answer(void)
{
	char k1[64], k2[64];
	printf("[notification and its answers]\n");
	screen(WEATHER);
	refused(WEATHER, "one.example", "198.51.100.11", 0);
	refused(WEATHER, "two.example", "198.51.100.12", 0);
	refused(WEATHER, NULL, "2001:db8::7", 0);
	refused(WEATHER, "one.example", "198.51.100.11", 0);
	CHECK(run(0, 0), "waits for the burst to settle");
	CHECK(run(1300, 1), "one call: %s", logbuf);
	CHECK(arg("call") && arg("content://io.stateoftheart.netgate") && arg("show") &&
	      arg("com.example.weather"), "call: %s", logbuf);
	CHECK(arg("hosts:s:one.example,two.example,2001\\:db8\\:\\:7"),
	      "addresses in order, colons escaped: %s", logbuf);
	CHECK(arg("total:i:3") && arg("ttl:i:600"), "total and ttl: %s", logbuf);
	snprintf(k1, sizeof k1, "%s", key());
	CHECK(strlen(k1) > 12 && k1[strlen(k1) - 1] == 'f', "key of a full list: %s", k1);
	CHECK(run(3000, 0), "no second call without news");

	refused(WEATHER, "three.example", "198.51.100.13", 0);
	CHECK(run(6000, 1) && arg("hosts:s:one.example,two.example,2001\\:db8\\:\\:7,three.example"),
	      "a new address joins: %s", logbuf);
	snprintf(k2, sizeof k2, "%s", key());
	CHECK(strcmp(k1, k2), "the key changes with the set");

	/* pressed on the older notification: three.example was not in it */
	answer(k1, "allow");
	CHECK(run(6000, 1) && arg("hosts:s:three.example") && arg("total:i:1"),
	      "the rest is asked again: %s", logbuf);
	CHECK(rule(WEATHER, "one.example") == 1 && rule(WEATHER, "two.example") == 1,
	      "allowed what was listed");
	CHECK(rule(WEATHER, "sub.one.example") == -1, "exactly that name, no subdomains");
	CHECK(rule(WEATHER, "three.example") == -1, "not what came later");
	CHECK(rule(BROWSER, "one.example") == -1, "only for this app");
	uint8_t v6[16];
	inet_pton(AF_INET6, "2001:db8::7", v6);
	ip_rule *r = pol_ip_cover(WEATHER, 6, v6);
	CHECK(r && r->action == ACT_ALLOW && r->prefix == 128, "address rule");
	struct ng_key4 k = { .uid = WEATHER };
	inet_pton(AF_INET, "198.51.100.11", &k.daddr);
	struct ng_verdict *v = fake_bp_ptr("pol4", &k);
	CHECK(v && v->action == NG_ACT_ALLOW, "the known address is open at once");
	CHECK(access(P("answers"), F_OK) == 0 && asks() == 1, "one question left");

	snprintf(k2, sizeof k2, "%s", key());
	answer(k2, "reject");
	CHECK(run(6000, 0) && rule(WEATHER, "three.example") == 0, "reject makes a deny rule");
	refused(WEATHER, "three.example", "198.51.100.13", 0);
	CHECK(asks() == 0, "and is not asked again");

	/* unlisted answers */
	int before = g_pol.next_rule_id;
	refused(WEATHER, "four.example", "198.51.100.14", 0);
	CHECK(run(6000, 1), "asked: %s", logbuf);
	snprintf(k1, sizeof k1, "deadbeef-%u-9999f", WEATHER);
	answer(k1, "allow");
	run(100, 0);
	CHECK((int)g_pol.next_rule_id == before && access(P("webui.log"), F_OK) == 0,
	      "a key of another run decides nothing, the page opens");
	remove(P("webui.log"));
	answer("rubbish", "allow");
	answer(key(), "maybe");
	answer("..", "allow");
	run(100, 0);
	CHECK((int)g_pol.next_rule_id == before && access(P("webui.log"), F_OK) != 0,
	      "rubbish is ignored");
	reset();
}

static void test_details(void)
{
	char b[64], k[64];
	printf("[details, long lists, the page]\n");
	screen(BROWSER);
	for (int i = 1; i <= 15; i++) {
		char ip[32];
		snprintf(b, sizeof b, "h%d.example", i);
		snprintf(ip, sizeof ip, "203.0.113.%d", i);
		refused(BROWSER, b, ip, 0);
	}
	CHECK(run(6000, 1) && arg("total:i:15") && strstr(logbuf, "h12.example\n") &&
	      !strstr(logbuf, "h13.example"), "12 of 15 are sent: %s", logbuf);
	snprintf(k, sizeof k, "%s", key());
	CHECK(k[strlen(k) - 1] == 'p', "key of a partial list: %s", k);
	int before = g_pol.next_rule_id;
	remove(P("webui.log"));
	answer(k, "allow");
	run(100, 0);
	CHECK((int)g_pol.next_rule_id == before, "a partial list cannot be allowed blindly");
	CHECK(access(P("webui.log"), F_OK) == 0, "it opens the page instead");
	CHECK(strstr(api("prompts", NULL), "\"pkg\":\"org.example.browser\"}"), "page of the app: %s",
	      api("prompts", NULL));
	remove(P("webui.log"));
	answer(k, "details");
	run(100, 0);
	CHECK(access(P("webui.log"), F_OK) == 0 && asks() == 15, "details decides nothing");
	FILE *f = fopen(P("api_comp_asks.json"), "w");
	fputs(api("asks", "{\"pkg\":\"org.example.browser\"}"), f);
	fclose(f);
	f = fopen(P("api_comp_prompts.json"), "w");
	fputs(api("prompts", NULL), f);
	fclose(f);
	CHECK(strstr(api("asks", "{\"pkg\":\"com.example.weather\"}"), "\"asks\":[]"), "per app");

	CHECK(strstr(api("asks.answer", "{\"pkg\":\"org.example.browser\",\"decision\":\"allow\","
	      "\"dests\":[\"h1.example\",\"h14.example\",\"evil.example\"]}"), "\"rules\":2"),
	      "the page allows what it listed");
	CHECK(rule(BROWSER, "h1.example") == 1 && rule(BROWSER, "h14.example") == 1 &&
	      rule(BROWSER, "evil.example") == -1 && asks() == 13, "and nothing else");
	CHECK(run(6000, 1) && arg("total:i:13"), "the notification follows: %s", logbuf);
	api("asks.answer", "{\"pkg\":\"org.example.browser\",\"decision\":\"deny\",\"dests\":[\"h2.example\"]}");
	CHECK(rule(BROWSER, "h2.example") == 0, "deny");
	api("asks.answer", "{\"pkg\":\"org.example.browser\",\"decision\":\"later\",\"dests\":[\"h3.example\"]}");
	refused(BROWSER, "h3.example", "203.0.113.3", 0);
	CHECK(rule(BROWSER, "h3.example") == -1 && asks() == 11, "not now: no rule, no question");
	CHECK(strstr(api("asks.answer", "{\"pkg\":\"org.example.browser\",\"decision\":\"allow\"}"),
	      "\"ok\":false") && strstr(api("asks.answer", NULL), "\"ok\":false"), "bad requests");

	/* rules made elsewhere close the question and the notification */
	run(6000, 1);
	api("rules.add", "{\"pkg\":\"org.example.browser\",\"host\":\"example\",\"action\":\"allow\"}");
	CHECK(run(6000, 1) && arg("cancel") && arg("org.example.browser") && asks() == 0,
	      "cancelled: %s", logbuf);
	reset();
}

static void test_ask_mode(void)
{
	uint32_t id;
	int dec = 0;
	long long at;
	printf("[ask mode]\n");
	screen(NOTES);
	mon_push_dns(NOTES, "sync.example", 1, NG_DNS_ASK, 0, NULL, 0);
	prompt_new(NOTES, "sync.example", "A", &id);
	CHECK(run(6000, 1) && arg("hosts:s:sync.example"), "held lookup: %s", logbuf);
	answer(key(), "allow");
	run(100, 0);
	CHECK(prompt_get(id, &dec, &at) && dec == 1 && rule(NOTES, "sync.example") == 1,
	      "allow releases the lookup");
	refused(NOTES, NULL, "192.0.2.50", 0);
	CHECK(run(6000, 1) && arg("hosts:s:192.0.2.50"), "a direct address is asked about too: %s", logbuf);
	reset();
	mon_push_dns(NOTES, "late.example", 1, NG_DNS_ASK, 0, NULL, 0);
	prompt_new(NOTES, "late.example", "A", &id);
	CHECK(run(6000, 1), "asked");
	prompts_expire(-1, 0);
	CHECK(prompt_get(id, &dec, &at) && dec == 2, "the lookup timed out");
	answer(key(), "allow");
	run(100, 0);
	CHECK(rule(NOTES, "late.example") == 1, "a late answer still makes the rule");
	reset();
}

static void test_forgets(void)
{
	printf("[time]\n");
	screen(WEATHER);
	refused(WEATHER, "slow.example", "198.51.100.40", 0);
	CHECK(run(6000, 1), "asked");
	CHECK(run(31 * 60000, 1) && arg("cancel") && asks() == 0, "forgotten after half an hour: %s", logbuf);
	skew = 0;
	reset();
	/* the app is reinstalled: its directory is a new one */
	run(2000, 0);
	CHECK(system("rm -rf \"$OUT/answers\"") == 0, "rm");
	run(2000, 0);
	refused(WEATHER, "again.example", "198.51.100.41", 0);
	CHECK(run(6000, 1), "asked");
	answer(key(), "allow");
	run(2000, 0);
	CHECK(rule(WEATHER, "again.example") == 1, "answers are seen after a reinstall");
}

static void test_failure(void)
{
	printf("[the app does not answer]\n");
	screen(WEATHER);
	put("content.reply", "Error while accessing provider:io.stateoftheart.netgate");
	refused(WEATHER, "f1.example", "198.51.100.50", 0);
	CHECK(run(6000, 1), "asked");
	CHECK(strstr(api("status", NULL), "Error while accessing"), "status shows why");
	CHECK(run(1000, 0), "not hammered");
	remove(P("content.reply"));
	CHECK(run(6000, 1) && arg("show"), "asked again later: %s", logbuf);
	CHECK(strstr(api("status", NULL), "\"error\":\"\""), "and the error is gone");
	put("content.reply", "Result: Bundle[{code=3}]");
	refused(WEATHER, "f2.example", "198.51.100.51", 0);
	CHECK(run(6000, 1), "asked");
	CHECK(run(60000, 0), "notifications switched off: no retries");
	CHECK(strstr(api("status", NULL), "companion app are off"), "status says so");
	remove(P("content.reply"));
	reset();
}

static void test_card(void)
{
	unsigned long long rx, tx;
	struct ng_stats st = { .allowed = 40, .denied = 5 };
	uint32_t u = WEATHER;
	printf("[status card]\n");
	put("proc/net/dev", "Inter-| Receive | Transmit\n face |bytes\n"
	    "    lo: 900 1 0 0 0 0 0 0 900 1 0 0 0 0 0 0\n"
	    " wlan0: 1000 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n"
	    "rmnet_ipa0: 5000 1 0 0 0 0 0 0 700 1 0 0 0 0 0 0\n"
	    "rmnet_data0: 5000 1 0 0 0 0 0 0 700 1 0 0 0 0 0 0\n");
	comp_traffic(&rx, &tx);
	CHECK(rx == 0 && tx == 0, "counts from the start of the daemon: %llu %llu", rx, tx);
	put("proc/net/dev", "h\nh\n    lo: 9900 1 0 0 0 0 0 0 9900 1 0 0 0 0 0 0\n"
	    " wlan0:1500 1 0 0 0 0 0 0 250 1 0 0 0 0 0 0\n"
	    "rmnet_ipa0: 9000 1 0 0 0 0 0 0 1700 1 0 0 0 0 0 0\n"
	    "rmnet_data0: 7000 1 0 0 0 0 0 0 1700 1 0 0 0 0 0 0\n"
	    "r_rmnet_data0: 7000 1 0 0 0 0 0 0 1700 1 0 0 0 0 0 0\n");
	bp_update("stats", &u, &st);
	g_d.attach_mask = 255;
	g_d.start_ms = now_ms() - 60000;
	screen(WEATHER);
	api("config.set", "{\"status_card\":true}");
	CHECK(run(3100, 1), "one call: %s", logbuf);
	int rules, total;
	char b[64];
	pol_counts(&total, &rules);
	snprintf(b, sizeof b, "rules:i:%d", rules);
	CHECK(arg("status") && arg("on") && arg(b), "state and rules: %s", logbuf);
	CHECK(arg("allowed:l:40") && arg("blocked:l:5"), "connections: %s", logbuf);
	CHECK(arg("rx:l:2500") && arg("tx:l:1050"), "wlan + rmnet_data, nothing twice: %s", logbuf);
	CHECK(arg("ttl:i:300"), "ttl in use: %s", logbuf);
	CHECK(run(60000, 0), "not renewed every minute");
	CHECK(run(61000, 1) && arg("status"), "renewed after two: %s", logbuf);
	g_d.attach_mask = 127;
	CHECK(run(6000, 1) && arg("fault"), "a missing hook shows at once: %s", logbuf);
	g_d.attach_mask = 255;
	CHECK(run(6000, 1) && arg("on"), "and its return: %s", logbuf);
	screen(0);
	CHECK(run(100000, 0), "screen off: not renewed yet");
	CHECK(run(55000, 1) && arg("ttl:i:1260"), "renewed before it runs out, for longer: %s", logbuf);
	CHECK(run(500000, 0), "then rarely");
	screen(BROWSER);
	CHECK(run(3100, 1) && arg("ttl:i:300"), "fresh figures when the phone is used again: %s", logbuf);
	api("config.set", "{\"status_card\":false}");
	CHECK(run(3100, 1) && arg("off"), "switched off: %s", logbuf);
	CHECK(run(700000, 0), "stays off");
	api("config.set", "{\"status_card\":true}");
	CHECK(run(3100, 1) && arg("on"), "and on again");

	refused(BROWSER, "bye.test", "203.0.113.200", 0);
	CHECK(run(6000, 1) && arg("show"), "a question is open: %s", logbuf);
	remove(P("content.log"));
	comp_stop();
	for (int i = 0; i < 50 && calls() < 2; i++)
		usleep(20 * 1000);
	CHECK(calls() == 2 && arg("off") && arg("cancel") && arg("org.example.browser"),
	      "shutdown takes everything away: %s", logbuf);
}

int main(int argc, char **argv)
{
	OUTDIR = argc > 1 ? argv[1] : ".";
	setenv("OUT", OUTDIR, 1);
	ng_quiet = 1;
	fw_sh = fake_sh;
	put("content", "#!/bin/sh\nD=$(dirname \"$0\")\n"
	    "{ printf '\\n'; printf '%s\\n' \"$@\"; echo ----; } >> \"$D/content.log\"\n"
	    "if [ -f \"$D/content.reply\" ]; then cat \"$D/content.reply\"; else echo 'Result: Bundle[{code=1}]'; fi\n");
	chmod(P("content"), 0755);
	mkdir(P("proc"), 0700);
	mkdir(P("proc/net"), 0700);
	char pol[512];
	snprintf(pol, sizeof pol, "%s", P("comp_policy.json"));
	put("comp_policy.json", "{\"version\":2,\"mode\":\"enforce\",\"default\":\"deny\",\"status_card\":true,\"apps\":["
	    "{\"pkg\":\"com.example.weather\",\"hosts\":[{\"host\":\"=api.weather.example\",\"action\":\"allow\"}]},"
	    "{\"pkg\":\"com.example.chat\",\"action\":\"allow\"},{\"pkg\":\"com.example.notes\",\"action\":\"ask\"},"
	    "{\"pkg\":\"com.example.bank\",\"action\":\"kill\"}],\"ip_rules\":[]}");
	g_d.policy_path = pol;
	g_d.no_radio = 1;
	if (pol_load(pol) < 0)
		return 2;
	pol_apply_bpf();
	CHECK(g_pol.notify == NOTIFY_ALL && g_pol.status_card == 1, "defaults for an older policy file");
	CHECK(comp_init() >= 0, "inotify");
	CHECK(comp_installed(), "companion is in packages.list");
	g_pol.status_card = 0; /* its own test below */
	pol_save(pol);

	test_who_is_asked();
	g_pol.status_card = 0;
	test_show_and_answer();
	test_details();
	test_ask_mode();
	test_forgets();
	test_failure();
	test_card();
	printf("%d checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
