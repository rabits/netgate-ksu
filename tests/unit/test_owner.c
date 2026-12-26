/* test_owner.c — a uid that goes to another app takes nothing along, and
 * addresses opened by a rule outlive the daemon.
 *
 * Every "life" is one run of the daemon: a child process with fresh state on
 * the files the previous one left. packages.list is replaced like the system
 * does it (new file, rename).
 */
#include "ng.h"
#include "fake_bp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/wait.h>

extern int ng_quiet;

static int fails, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; \
	printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
	printf("\n"); } } while (0)

static int fake_sh(const char *cmd, const char *input, char *out, size_t on)
{
	(void)input;
	if (out && on)
		snprintf(out, on, "%s", strstr(cmd, "-S OUTPUT") ? "-A OUTPUT -j DD\n" : "");
	return 0;
}

static void put(const char *path, const char *txt)
{
	char tmp[600];
	snprintf(tmp, sizeof tmp, "%s.new", path);
	FILE *f = fopen(tmp, "w");
	fputs(txt, f);
	fclose(f);
	rename(tmp, path);
}

static char *get(const char *path)
{
	char *b = NULL;
	size_t n;
	return read_file(path, &b, &n) < 0 ? strdup("") : b;
}

static char *api(const char *method, const char *body)
{
	sbuf o;
	sb_init(&o);
	api_route(method, body, strlen(body), &o);
	return o.b ? o.b : strdup("");
}

/* one API call, checked for a piece of the reply (not = must be absent) */
static void expect(const char *method, const char *body, const char *want, int not)
{
	char *js = api(method, body);
	CHECK((strstr(js, want) != NULL) == !not, "%s %s: %s %s\n    %s", method, body,
	      not ? "unexpected" : "missing", want, js);
	free(js);
}

static struct ng_verdict *row4(uint32_t uid, const char *ip)
{
	struct ng_key4 k = { .uid = uid };
	inet_pton(AF_INET, ip, &k.daddr);
	return fake_bp_ptr("pol4", &k);
}

static int mode_row(uint32_t uid)
{
	struct ng_uid_act *a = fake_bp_ptr("uid_action", &uid);
	return a ? a->action : -1;
}

static int learn(uint32_t uid, const char *ip, const char *host)
{
	enum rule_action act;
	uint32_t rid = 0, a;
	inet_pton(AF_INET, ip, &a);
	return pol_match_dns(uid, host, &act, &rid) && act == ACT_ALLOW
	               ? plane_learn(uid, 4, &a, rid, 60, host) : 0;
}

static int rules_of(const char *pkg)
{
	app_rule *a = pol_app_find(pkg);
	return a ? a->nhosts : -1;
}

/* the start of cmd_serve() */
static void boot(void)
{
	pol_load(g_d.policy_path);
	hist_load(NG_HISTORY);
	owners_sync();
	plane_load(NG_LEARNED);
	pol_apply_bpf();
}

static void halt_(void)
{
	hist_save(NG_HISTORY);
	plane_save(NG_LEARNED);
	pol_save(g_d.policy_path);
}

static void life(const char *name, void (*fn)(void))
{
	int st = 0;
	printf("[%s]\n", name);
	fflush(stdout);
	pid_t p = fork();
	if (!p) {
		fails = checks = 0;
		boot();
		fn();
		halt_();
		printf("  %d checks\n", checks);
		fflush(stdout);
		_exit(fails ? 1 : 0);
	}
	waitpid(p, &st, 0);
	if (!WIFEXITED(st) || WEXITSTATUS(st))
		fails++;
}

#define L(pkg, uid) pkg " " uid " 0 /data/user/0/" pkg " default:targetSdkVersion=36 3003 0 1 1 @null\n"
#define SYS "android 1000 0 /data/system platform:privapp:targetSdkVersion=36 1065,3002 0 36 1 @system\n"

/* ---- a policy and history of the version that kept rules by uid ---- */
static const char OLD_POLICY[] =
	"{\"version\":2,\"mode\":\"enforce\",\"default\":\"deny\",\"learn_floor_s\":3600,"
	"\"upstream_dns\":[\"127.0.0.1:9\"],\"apps\":["
	" {\"pkg\":\"uid:10267\",\"hosts\":["
	"   {\"host\":\"=ha.example.net\",\"action\":\"allow\",\"rule_id\":14,\"hits\":44},"
	"   {\"host\":\"=both.example\",\"action\":\"deny\",\"rule_id\":15}]},"
	" {\"pkg\":\"com.home.min\",\"action\":\"deny\",\"hosts\":["
	"   {\"host\":\"=both.example\",\"action\":\"allow\",\"rule_id\":16}]},"
	" {\"pkg\":\"uid:10279\",\"action\":\"allow\"},"
	" {\"pkg\":\"uid:10500\",\"action\":\"allow\"},"
	" {\"pkg\":\"uid:1010030\",\"action\":\"allow\"}],"
	"\"ip_rules\":["
	" {\"dest\":\"8.8.8.8\",\"action\":\"allow\",\"rule_id\":4,\"pkg\":\"uid:0\"},"
	" {\"dest\":\"192.0.2.1\",\"action\":\"allow\",\"rule_id\":5,\"pkg\":\"uid:10267\"},"
	" {\"dest\":\"192.0.2.2\",\"action\":\"allow\",\"rule_id\":6,\"uid\":10267}]}";
static const char OLD_HISTORY[] =
	"#netgate-history v1\n"
	"10030\tha.lan\t192.168.21.149\t443,0,0,0\t1\t0\t48\t35\t2\t13\t1000\t2000\n"
	"10267\tha.example.net\t192.0.2.69\t443,0,0,0\t1\t0\t15\t35\t2\t14\t1000\t2000\n"
	"1000\ttime.example\t-\t0,0,0,0\t0\t0\t1\t0\t0\t0\t1000\t2000\n";

static const char APPS1[] = SYS L("com.old.home", "10030") L("com.home.min", "10267")
	L("org.chat", "10279");

static void old_rules_are_bound(void)
{
	CHECK(rules_of("uid:10267") < 0 && rules_of("com.home.min") == 2,
	      "uid rules moved into the package's entry (%d)", rules_of("com.home.min"));
	host_rule *hr = pol_find_host(14, NULL);
	CHECK(hr && hr->hits == 44, "id and statistics kept");
	CHECK(pol_find_host(15, NULL) && !pol_find_host(16, NULL), "of two equal rules the deny stays");
	CHECK(pol_app_find("com.home.min")->def == ACT_DENY, "explicit mode kept");
	CHECK(rules_of("org.chat") == 0 && mode_row(10279) == NG_ACT_ALLOW, "mode-only entry renamed");
	CHECK(!strcmp(pol_find_ip(5)->pkg, "com.home.min") && !strcmp(pol_find_ip(6)->pkg, "com.home.min") &&
	      pol_find_ip(6)->uid == NG_UID_NONE, "address rules bound");
	CHECK(row4(10267, "192.0.2.1") && row4(10267, "192.0.2.2"), "and still in force");
	CHECK(!strcmp(pol_find_ip(4)->pkg, "uid:0"), "privileged uids are fixed: untouched");
	CHECK(rules_of("uid:10500") == 0, "a uid nobody has keeps its rule for now");
	char *f = get(g_d.policy_path);
	CHECK(!strstr(f, "uid:10267") && strstr(f, "com.home.min"), "saved");
	free(f);
	expect("app.get", "{\"pkg\":\"com.old.home\"}", "ha.lan", 0);
	CHECK(learn(10267, "192.0.2.69", "ha.example.net") == 1, "address opened by rule 14");
}

/* ---- the same apps after a restart ---- */
static void addresses_survive(void)
{
	struct ng_verdict *v = row4(10267, "192.0.2.69");
	CHECK(v && v->action == NG_ACT_ALLOW && v->rule_id == 14, "open at once, no new lookup");
	long long left = v ? ((long long)v->expires_ns - now_ns()) / 1000000000LL : 0;
	CHECK(left > 3500 && left <= 3600, "the row keeps its end of life (%lld s)", left);
	CHECK(iphost_lookup(10267, 4, &(uint32_t){ inet_addr("192.0.2.69") }) != NULL, "and its name");

	/* rules made through the uid belong to the package */
	expect("rules.add", "{\"pkg\":\"uid:10030\",\"host\":\"=ha.lan\",\"action\":\"allow\"}", "\"ok\":true", 0);
	expect("rules.add", "{\"uid\":10030,\"dest\":\"192.0.2.30\",\"action\":\"allow\"}", "\"ok\":true", 0);
	expect("app.mode", "{\"pkg\":\"uid:10030\",\"mode\":\"allow\"}", "\"ok\":true", 0);
	CHECK(rules_of("com.old.home") == 1 && rules_of("uid:10030") < 0, "bound when made");
	expect("app.get", "{\"pkg\":\"uid:10030\"}", "\"pkg\":\"com.old.home\"", 0);
	CHECK(learn(10030, "192.168.21.149", "ha.lan") == 1 && mode_row(10030) == NG_ACT_ALLOW, "in force");
}

/* ---- the app goes, another one gets its uid ---- */
static void uid_is_reused(void)
{
	mon_push_dns(10030, "ha.lan", 1, NG_DNS_LEARN, 1, NULL, 0);
	put(NG_PACKAGES_LIST, SYS L("com.home.min", "10267") L("org.chat", "10279"));
	packages_sync(0);
	CHECK(mode_row(10030) < 0 && !row4(10030, "192.0.2.30") && !row4(10030, "192.168.21.149"),
	      "app removed: nothing is open for its uid");
	CHECK(rules_of("com.old.home") == 1, "its rules wait for it");
	expect("app.get", "{\"uid\":10030}", "ha.lan", 0);

	put(NG_PACKAGES_LIST, SYS L("com.new.social", "10030") L("com.home.min", "10267") L("org.chat", "10279"));
	uint32_t pid = 0;
	int dec = 0;
	long long t;
	prompt_new(10030, "ha.lan", "A", &pid);
	expect("app.get", "{\"pkg\":\"com.new.social\"}", "\"mode\":\"deny\",\"explicit\":false", 0);
	expect("app.get", "{\"pkg\":\"com.new.social\"}", "\"hosts\":[],\"ips\":[],\"dests\":[],\"learned\":[]", 0);
	expect("monitor", "{\"pkg\":\"com.new.social\"}", "ha.lan", 1);
	expect("monitor", "{}", "\"pkg\":\"com.old.home\"", 0);
	CHECK(mode_row(10030) < 0 && !row4(10030, "192.0.2.30") && !row4(10030, "192.168.21.149"),
	      "nothing is open for the new app");
	CHECK(prompt_get(pid, &dec, &t) && dec == 2, "an open question of the old app is refused");
	CHECK(rules_of("uid:1010030") < 0, "nor for its copy of another user");
	CHECK(row4(10267, "192.0.2.69") != NULL, "other apps are untouched");
	uint64_t s = pol_pkg_sum();
	packages_sync(0);
	CHECK(s == pol_pkg_sum() && !pol_pkgs_stale(), "read once per change");

	/* the old app comes back under another uid */
	put(NG_PACKAGES_LIST, SYS L("com.new.social", "10030") L("com.old.home", "10031")
	    L("com.home.min", "10267") L("org.chat", "10279"));
	packages_sync(0);
	CHECK(mode_row(10031) == NG_ACT_ALLOW && row4(10031, "192.0.2.30") && mode_row(10030) < 0,
	      "its rules follow it");
	expect("app.get", "{\"pkg\":\"com.new.social\"}", "\"hosts\":[]", 0);
	char *h = get(NG_HISTORY);
	CHECK(!strstr(h, "10030\t"), "history on disk is clean at once");
	free(h);
}

/* ---- it happened while the daemon was not running ---- */
static void reused_while_off(void)
{
	CHECK(!row4(10267, "192.0.2.69") && !row4(10267, "192.0.2.1") && mode_row(10267) < 0,
	      "opened addresses and rules did not pass to the new app");
	expect("app.get", "{\"pkg\":\"com.other\"}", "\"hosts\":[],\"ips\":[],\"dests\":[],\"learned\":[]", 0);
	CHECK(rules_of("com.home.min") == 2 && row4(10268, "192.0.2.1"), "they stay with their package");
	CHECK(rules_of("uid:10500") < 0 && mode_row(10500) < 0, "a rule for a uid nobody had goes too");

	/* a backup of the old version: whose uids it means is not known */
	expect("rules.import", OLD_POLICY, "\"ok\":true,\"left_out\":7", 0);
	CHECK(mode_row(10279) < 0 && !row4(10267, "192.0.2.1") && rules_of("com.other") < 0,
	      "an old backup gives no uid rule to today's owner");
	CHECK(rules_of("com.home.min") == 1 && pol_find_ip(4), "what names a package is imported");
	char *ex = api("rules", "");
	CHECK(strstr(ex, "\"version\": 3"), "new exports are told apart");
	expect("rules.import", ex, "\"left_out\":0", 0);
	free(ex);
}

int main(int argc, char **argv)
{
	static char pol[600];
	ng_quiet = getenv("NG_VERBOSE") ? 0 : 1;
	fw_sh = fake_sh;
	snprintf(pol, sizeof pol, "%s/policy.json", argc > 1 ? argv[1] : ".");
	g_d.policy_path = pol;
	g_d.no_radio = 1;
	put(pol, OLD_POLICY);
	put(NG_HISTORY, OLD_HISTORY);
	put(NG_PACKAGES_LIST, APPS1);
	unlink(NG_OWNERS);
	unlink(NG_LEARNED);

	life("rules kept by uid are bound to the package", old_rules_are_bound);
	life("opened addresses outlive the daemon", addresses_survive);
	life("a uid goes to another app", uid_is_reused);
	put(NG_PACKAGES_LIST, SYS L("com.new.social", "10030") L("com.other", "10267")
	    L("com.home.min", "10268") L("org.chat", "10279") L("com.late", "10500"));
	life("... while the daemon was off", reused_while_off);

	printf("%s\n", fails ? "FAILED" : "all good");
	return fails ? 1 : 0;
}
