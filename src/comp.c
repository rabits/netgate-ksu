/* SPDX-License-Identifier: GPL-2.0
 * comp.c — the companion app (companion/, io.stateoftheart.netgate).
 *
 * The app only draws: a permanent status card, and a question when the app
 * ON SCREEN was refused (or, in ask mode, is waiting for) an address no rule
 * covers. Everything is decided here.
 *
 *   netgated -> app   `content call` to the app's provider, one child at a
 *                     time, never waited for (MagicOS starts an app for a
 *                     root provider call, not for a broadcast)
 *   app -> netgated   an empty file NG_ANSWERS/KEY.DECISION, seen with
 *                     inotify; the directory belongs to the app alone
 *
 * KEY names the exact set of addresses a notification listed: every address
 * gets a rising number, the key carries the highest one shown. An address
 * that came later is never covered by an answer to an older notification,
 * and a set that was not listed completely ('p' keys) takes no answer at all
 * — Details leads to the WebUI, which lists everything.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <arpa/inet.h>
#include <sys/inotify.h>
#include <sys/wait.h>

#ifndef NG_CONTENT
#define NG_CONTENT "/system/bin/content"
#endif
#ifndef NG_WEBUI_CMD
#define NG_WEBUI_CMD "sh " NG_MODDIR "/scripts/open_webui.sh"
#endif
#ifndef NG_ANSWERS
#define NG_ANSWERS "/data/user/0/" NG_COMPANION "/files/answers"
#endif
#ifndef NG_PROC
#define NG_PROC "/proc"
#endif
#ifndef NG_TOPAPP
#define NG_TOPAPP "/dev/cpuset/top-app/cgroup.procs"
#endif

#define G_MAX 16              /* apps with open questions */
#define D_MAX 64              /* addresses per app */
#define LIST_MAX 12           /* addresses sent to the notification */
#define ASK_TTL_S 600         /* a notification leaves by itself */
#define KEEP_MS (30 * 60000LL) /* an unanswered address is forgotten */
#define SETTLE_MS 1200        /* an app asks for several names at once */
#define UPDATE_MS 4000        /* pace of a growing notification */
#define TOP_MS 500            /* reuse of "who is on screen" */
#define JOB_TIMEOUT_MS 20000
#define CARD_USED_MS 120000   /* card refresh while the phone is in use ... */
#define CARD_IDLE_MS 600000   /* ... and while it is not */

typedef struct {
	char name[192];           /* host, or an address without a name */
	uint8_t is_ip;
	uint8_t asked;            /* held by ask mode or an ask rule */
	uint8_t hush;             /* "Not now" */
	uint32_t seq;
	long long last_ms;
} dest;

typedef struct {
	uint32_t uid;             /* 0 = free slot */
	char pkg[128];
	dest d[D_MAX];
	int n;
	int over;                 /* addresses that found no room */
	int dirty;                /* the notification must be redrawn */
	int shown;                /* a notification may be on screen */
	long long due_ms, sent_ms;
} group;

typedef struct {
	pid_t pid;
	int fd;
	long long start_ms;
	char out[512];
	size_t n;
} child;

enum { JOB_NONE, JOB_SHOW, JOB_CANCEL, JOB_CARD };

static group G[G_MAX];
static uint32_t g_seq;
static char g_nonce[9];
static child job = { .pid = -1, .fd = -1 }, web = { .pid = -1, .fd = -1 };
static int job_kind;
static uint32_t job_uid;
static int g_ifd = -1, g_wd = -1;
static long long g_rearm_ms, g_retry_ms, g_prune_ms, g_card_ms, g_look_ms;
static int g_fails, g_card_ttl_ms, g_card_sig, g_card_on;
static char g_err[96];
static char g_goto[128];
static long long g_goto_ms;

/* ---- helpers ---- */

/* /proc and cgroupfs files report size 0, read_file() would stop there */
static int slurp(const char *path, char *b, size_t n)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	size_t k = 0;
	ssize_t r;
	while (k + 1 < n && (r = read(fd, b + k, n - 1 - k)) > 0)
		k += (size_t)r;
	close(fd);
	b[k] = 0;
	return (int)k;
}

int comp_installed(void)
{
	return pol_uid_of(NG_COMPANION) != NG_UID_NONE;
}

/* Names travel through a shell command line and are shown to the user: only
 * what a host name or an address is made of. */
static int plain(const char *s)
{
	if (!*s)
		return 0;
	for (; *s; s++)
		if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
		      (*s >= '0' && *s <= '9') || strchr("._-:", *s)))
			return 0;
	return 1;
}

/* Uids on screen: ActivityManager keeps the resumed app's processes at
 * oom_score_adj 0 in the top-app cpuset; what else is in there (system
 * processes, the keyboard) has another value. Nobody while the screen is
 * off. Two short reads instead of a `dumpsys activity` per refused packet. */
static int top_uids(const uint32_t **l)
{
	static uint32_t uids[8];
	static int n;
	static long long at;
	long long now = now_ns() / 1000000;
	*l = uids;
	if (at && now - at < TOP_MS)
		return n;
	at = now;
	n = 0;
	char procs[4096], path[128], b[1024];
	if (slurp(NG_TOPAPP, procs, sizeof procs) <= 0)
		return 0;
	char *save = NULL;
	for (char *p = strtok_r(procs, "\n", &save); p && n < 8;
	     p = strtok_r(NULL, "\n", &save)) {
		snprintf(path, sizeof path, NG_PROC "/%d/oom_score_adj", atoi(p));
		if (slurp(path, b, sizeof b) <= 0 || strtol(b, NULL, 10) != 0)
			continue;
		snprintf(path, sizeof path, NG_PROC "/%d/status", atoi(p));
		if (slurp(path, b, sizeof b) <= 0)
			continue;
		char *u = strstr(b, "\nUid:");
		uint32_t uid = u ? (uint32_t)strtoul(u + 5, NULL, 10) : 0;
		if (uid >= NG_FIRST_APP_UID)
			uids[n++] = uid;
	}
	return n;
}

static int on_screen(uint32_t uid)
{
	const uint32_t *l;
	int n = top_uids(&l);
	for (int i = 0; i < n; i++)
		if (l[i] == uid)
			return 1;
	return 0;
}

/* Is this a question at all? An app the user set to "Allow listed" has its
 * answer: nothing but the list. One that merely follows a deny default was
 * never decided about. */
static int wanted(uint32_t uid, int asked)
{
	int expl = 0;
	if (g_pol.notify == NOTIFY_OFF || !g_pol.mode_enforce)
		return 0;
	enum rule_action m = pol_app_action(uid, &expl);
	if (m == ACT_KILL)
		return 0;
	if (asked || m == ACT_ASK)
		return 1;
	return m == ACT_DENY && !expl && g_pol.notify == NOTIFY_ALL;
}

/* a rule answers for it by now */
static int covered(uint32_t uid, const dest *d)
{
	if (d->is_ip) {
		uint8_t a[16];
		int fam = strchr(d->name, ':') ? 6 : 4;
		if (inet_pton(fam == 6 ? AF_INET6 : AF_INET, d->name, a) != 1)
			return 1;
		ip_rule *r = pol_ip_cover(uid, fam, a);
		return r && r->action != ACT_ASK;
	}
	enum rule_action act;
	uint32_t rid;
	return pol_match_dns(uid, d->name, &act, &rid) && act != ACT_ASK;
}

/* ---- the open questions ---- */

static group *group_of(uint32_t uid)
{
	for (int i = 0; i < G_MAX; i++)
		if (G[i].uid == uid)
			return &G[i];
	return NULL;
}

static group *group_new(uint32_t uid)
{
	group *g = group_of(0);
	for (int i = 0; !g && i < G_MAX; i++)
		if (!G[i].shown && !(job.pid > 0 && job_uid == G[i].uid))
			g = &G[i];
	if (!g)
		return NULL;
	memset(g, 0, sizeof *g);
	pol_name_of_uid(uid, g->pkg, sizeof g->pkg);
	if (strchr(g->pkg, ':') || !plain(g->pkg))
		return NULL; /* a uid without a package: no rule could name it */
	g->uid = uid;
	return g;
}

static int open_count(const group *g)
{
	int n = 0;
	for (int i = 0; i < g->n; i++)
		n += !g->d[i].hush;
	return n;
}

static void drop(group *g, int i)
{
	g->d[i] = g->d[--g->n];
}

static void redraw(group *g, long long now)
{
	if (g->dirty)
		return;
	g->dirty = 1;
	g->due_ms = now + SETTLE_MS;
	if (g->due_ms < g->sent_ms + UPDATE_MS)
		g->due_ms = g->sent_ms + UPDATE_MS;
}

void comp_note(uint32_t uid, const char *host, const char *ip, int asked)
{
	if (uid < NG_FIRST_APP_UID || uid == NG_UID_NONE || !wanted(uid, asked) ||
	    !comp_installed())
		return;
	int is_ip = !host || !host[0];
	const char *name = is_ip ? ip : host;
	char v6[INET6_ADDRSTRLEN];
	struct in6_addr a6;
	/* the monitor writes all eight groups out: too long for a notification */
	if (is_ip && ip && inet_pton(AF_INET6, ip, &a6) == 1)
		name = inet_ntop(AF_INET6, &a6, v6, sizeof v6);
	if (!name || !plain(name) || strlen(name) >= sizeof G[0].d[0].name ||
	    !on_screen(uid))
		return;
	long long now = now_ms();
	group *g = group_of(uid);
	if (!g && !(g = group_new(uid)))
		return;
	for (int i = 0; i < g->n; i++) {
		dest *d = &g->d[i];
		if (strcmp(d->name, name))
			continue;
		if (!d->hush)
			d->last_ms = now;
		/* still wanted after its notification timed out: ask again */
		if (!d->hush && g->sent_ms && now - g->sent_ms > ASK_TTL_S * 1000LL)
			redraw(g, now);
		return;
	}
	dest d = { .is_ip = (uint8_t)is_ip, .asked = (uint8_t)asked, .last_ms = now };
	snprintf(d.name, sizeof d.name, "%s", name);
	if (covered(uid, &d))
		return;
	if (g->n == D_MAX) {
		if (!g->over++)
			redraw(g, now);
		return;
	}
	d.seq = ++g_seq;
	g->d[g->n++] = d;
	redraw(g, now);
}

static void prune(long long now)
{
	for (int i = 0; i < G_MAX; i++) {
		group *g = &G[i];
		if (!g->uid)
			continue;
		int had = open_count(g);
		for (int k = g->n - 1; k >= 0; k--)
			if (now - g->d[k].last_ms > KEEP_MS || covered(g->uid, &g->d[k]) ||
			    !wanted(g->uid, g->d[k].asked))
				drop(g, k);
		int left = open_count(g);
		if (left != had)
			g->over = 0;
		if (!left)
			g->dirty = 0;
		else if (left != had && g->shown)
			redraw(g, now);
		if (!g->n && !g->shown)
			g->uid = 0;
	}
}

/* ---- the answer ---- */

static int add_rule(const group *g, const dest *d, int allow, int *applied)
{
	sbuf j;
	char err[128] = "";
	uint32_t rid = 0;
	sb_init(&j);
	sb_printf(&j, "{\"pkg\":\"%s\",\"%s\":\"%s%s\",\"action\":\"%s\","
	              "\"desc\":\"notification\"}",
	          g->pkg, d->is_ip ? "dest" : "host", d->is_ip ? "" : "=", d->name,
	          allow ? "allow" : "deny");
	int rc = pol_add_rule_json(j.b, j.len, err, sizeof err, &rid);
	sb_free(&j);
	if (rc < 0) {
		ng_log("companion: %s %s: %s", g->pkg, d->name, err);
		return -1;
	}
	if (allow)
		*applied += plane_retro(rid);
	if (!d->is_ip)
		prompt_settle(g->uid, d->name, allow, rid);
	return 0;
}

/* rules for the open addresses with a number up to `seq` (or the named one);
 * returns how many were made */
static int decide(group *g, uint32_t seq, const char *name, int allow,
                  int *applied)
{
	int made = 0;
	for (int i = g->n - 1; i >= 0; i--) {
		dest d = g->d[i];
		if (name ? strcmp(d.name, name) != 0 : (d.hush || d.seq > seq))
			continue;
		if (add_rule(g, &d, allow, applied) < 0)
			continue;
		made++;
		drop(g, i);
	}
	return made;
}

static void open_page(const char *pkg, long long now)
{
	snprintf(g_goto, sizeof g_goto, "%s", pkg);
	g_goto_ms = now;
	if (web.pid > 0)
		return; /* being opened: it will find the page above */
	web.n = 0;
	web.start_ms = now;
	web.pid = spawn_sh(NG_WEBUI_CMD, &web.fd);
	if (web.pid < 0)
		ng_log("companion: cannot open the WebUI: %s", strerror(errno));
}

static void on_answer(char *name, long long now)
{
	char *dot = strrchr(name, '.'), nonce[9] = "", full = 0;
	unsigned uid = 0, seq = 0;
	if (!dot)
		return;
	*dot++ = 0;
	int details = !strcmp(dot, "details"), allow = !strcmp(dot, "allow");
	if (!details && !allow && strcmp(dot, "reject"))
		return;
	if (!strcmp(name, "status")) {
		open_page("", now);
		return;
	}
	if (sscanf(name, "%8[0-9a-f]-%u-%u%c", nonce, &uid, &seq, &full) != 4)
		return;
	group *g = uid ? group_of(uid) : NULL;
	int mine = g && !strcmp(nonce, g_nonce);
	if (!details && mine && full == 'f') {
		int applied = 0, made = decide(g, seq, NULL, allow, &applied);
		g->shown = 0; /* the app took it away */
		if (open_count(g)) {
			g->sent_ms = 0;
			redraw(g, now);
		}
		if (made) {
			policy_changed(1);
			ng_log("companion: %s: %s %d address(es), %d opened at once",
			       g->pkg, allow ? "allowed" : "rejected", made, applied);
			return;
		}
	}
	/* Details; or an answer to a question of a previous run or one that is
	 * over: nothing is decided blindly, the page shows where things stand */
	char pkg[128];
	pol_name_of_uid(uid, pkg, sizeof pkg);
	open_page(strchr(pkg, ':') ? "" : pkg, now);
}

static void scan_answers(long long now)
{
	DIR *d = opendir(NG_ANSWERS);
	struct dirent *e;
	if (!d)
		return;
	while ((e = readdir(d))) {
		char name[128];
		if (e->d_name[0] == '.' || strlen(e->d_name) >= sizeof name)
			continue;
		memcpy(name, e->d_name, strlen(e->d_name) + 1);
		if (unlinkat(dirfd(d), name, 0) == 0)
			on_answer(name, now);
	}
	closedir(d);
}

int comp_init(void)
{
	unsigned char r[4] = { 0 };
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0 || read(fd, r, sizeof r) != sizeof r)
		ng_log("companion: no random numbers");
	if (fd >= 0)
		close(fd);
	snprintf(g_nonce, sizeof g_nonce, "%02x%02x%02x%02x", r[0], r[1], r[2], r[3]);
	if (g_ifd < 0)
		g_ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	return g_ifd;
}

int comp_fd(void) { return g_ifd; }

void comp_on_event(void)
{
	char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
	ssize_t r;
	while ((r = read(g_ifd, buf, sizeof buf)) > 0)
		for (char *p = buf; p < buf + r;) {
			struct inotify_event *e = (struct inotify_event *)p;
			p += sizeof *e + e->len;
			if ((e->mask & IN_IGNORED) && e->wd == g_wd)
				g_wd = -1; /* reinstalled, or its data cleared */
		}
	scan_answers(now_ms());
}

/* ---- calls into the app ---- */

static void end_child(child *c)
{
	if (c->fd >= 0)
		close(c->fd);
	if (c->pid > 0 && waitpid(c->pid, NULL, WNOHANG) == 0) {
		kill(c->pid, SIGKILL);
		waitpid(c->pid, NULL, 0);
	}
	c->pid = c->fd = -1;
}

/* 1 = finished (output in c->out), 0 = still running or idle */
static int poll_child(child *c, long long now)
{
	char b[512];
	if (c->pid <= 0)
		return 0;
	for (;;) {
		ssize_t r = read(c->fd, b, sizeof b);
		if (r > 0) {
			size_t k = sizeof c->out - 1 - c->n;
			if ((size_t)r < k)
				k = (size_t)r;
			memcpy(c->out + c->n, b, k);
			c->n += k;
			continue;
		}
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0 && errno == EAGAIN && now - c->start_ms < JOB_TIMEOUT_MS &&
		    now >= c->start_ms)
			return 0;
		c->out[c->n] = 0;
		end_child(c);
		return 1;
	}
}

static void start_job(int kind, uint32_t uid, const char *cmd, long long now)
{
	job.n = 0;
	job.start_ms = now;
	job_kind = kind;
	job_uid = uid;
	job.pid = spawn_sh(cmd, &job.fd);
	if (job.pid < 0)
		g_retry_ms = now + 5000;
}

#define CALL "exec " NG_CONTENT " call --uri content://" NG_COMPANION " --method "

static void send_show(group *g, long long now)
{
	sbuf c;
	uint32_t seq = 0;
	int listed = 0, total = open_count(g) + g->over;
	sb_init(&c);
	sb_printf(&c, CALL "show --arg '%s' --extra 'hosts:s:", g->pkg);
	/* oldest first, so that the list only grows at its end */
	for (uint32_t last = 0; listed < LIST_MAX; listed++) {
		const dest *m = NULL;
		for (int i = 0; i < g->n; i++)
			if (!g->d[i].hush && g->d[i].seq > last &&
			    (!m || g->d[i].seq < m->seq))
				m = &g->d[i];
		if (!m)
			break;
		seq = last = m->seq;
		sb_puts(&c, listed ? "," : "");
		for (const char *p = m->name; *p; p++)
			sb_printf(&c, *p == ':' ? "\\%c" : "%c", *p); /* content's own escape */
	}
	sb_printf(&c, "' --extra 'key:s:%s-%u-%u%c' --extra total:i:%d "
	              "--extra ttl:i:%d 2>&1",
	          g_nonce, g->uid, seq, listed == total ? 'f' : 'p', total, ASK_TTL_S);
	g->dirty = 0;
	g->sent_ms = now;
	g->shown = 1;
	start_job(JOB_SHOW, g->uid, c.b, now);
	sb_free(&c);
}

static void send_cancel(group *g, long long now)
{
	char cmd[384];
	snprintf(cmd, sizeof cmd, CALL "cancel --arg '%s' 2>&1", g->pkg);
	g->shown = 0;
	start_job(JOB_CANCEL, g->uid, cmd, now);
}

/* ---- the status card ---- */

/* bytes through the phone's own uplinks since the daemon started. rmnet_ipa0
 * carries what rmnet_data* already count; tunnels run inside these too. */
void comp_traffic(unsigned long long *rx, unsigned long long *tx)
{
	static struct { char name[16]; unsigned long long rx, tx; } last[24];
	static unsigned long long srx, stx;
	static int n, primed;
	char b[16384];
	if (slurp(NG_PROC "/net/dev", b, sizeof b) > 0) {
		char *save = NULL;
		for (char *l = strtok_r(b, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
			char name[16];
			unsigned long long r, t;
			if (sscanf(l, " %15[^: ]: %llu %*u %*u %*u %*u %*u %*u %*u %llu",
			           name, &r, &t) != 3 ||
			    (strncmp(name, "wlan", 4) && strncmp(name, "rmnet_data", 10) &&
			     strncmp(name, "ccmni", 5) && strncmp(name, "eth", 3)))
				continue;
			int i = 0;
			while (i < n && strcmp(last[i].name, name))
				i++;
			if (i == n) {
				if (n == 24)
					continue;
				n++;
				snprintf(last[i].name, sizeof last[i].name, "%s", name);
				last[i].rx = primed ? 0 : r;
				last[i].tx = primed ? 0 : t;
			}
			srx += r >= last[i].rx ? r - last[i].rx : r; /* counters restarted */
			stx += t >= last[i].tx ? t - last[i].tx : t;
			last[i].rx = r;
			last[i].tx = t;
		}
		primed = 1;
	}
	*rx = srx;
	*tx = stx;
}

static const char *card_state(void)
{
	if (g_d.panic_airplane || g_d.anchor_fails ||
	    g_d.attach_mask != (1 << NG_CGROUP_PROGS) - 1)
		return "fault";
	return g_pol.mode_enforce ? "on" : "monitor";
}

static void send_card(const char *state, int rules, int used, long long now)
{
	unsigned long long rx, tx, ok = 0, no = 0;
	char cmd[640];
	comp_traffic(&rx, &tx);
	mon_totals(&ok, &no);
	/* renewed at half of its life: a daemon that is gone loses the card */
	g_card_ttl_ms = 2 * (used ? CARD_USED_MS : CARD_IDLE_MS) + 60000;
	snprintf(cmd, sizeof cmd, CALL "status --arg %s --extra rules:i:%d "
	         "--extra allowed:l:%llu --extra blocked:l:%llu --extra rx:l:%llu "
	         "--extra tx:l:%llu --extra since:l:%lld --extra ttl:i:%d 2>&1",
	         state, rules, ok, no, rx, tx, g_d.start_ms, g_card_ttl_ms / 1000);
	g_card_ms = now;
	g_card_sig = (state[0] << 16) ^ rules;
	g_card_on = 1;
	start_job(JOB_CARD, 0, cmd, now);
}

static int card_due(const char *state, int rules, int used, long long now)
{
	long long age = now - g_card_ms;
	if (!g_card_on || age < 0)
		return 1;
	if (g_card_sig != ((state[0] << 16) ^ rules) && age >= 5000)
		return 1;
	/* also before a card sent while in use runs out in a pocket */
	long long every = used ? CARD_USED_MS : CARD_IDLE_MS;
	return age >= (every < g_card_ttl_ms / 2 ? every : g_card_ttl_ms / 2);
}

/* ---- main loop hooks ---- */

static void job_done(long long now)
{
	const char *c = strstr(job.out, "code=");
	int code = c ? atoi(c + 5) : 0;
	if (code == 1 || code == 2) {
		g_fails = 0;
		g_retry_ms = 0;
		g_err[0] = 0;
		return;
	}
	if (code == 3) { /* asking again would not change it */
		snprintf(g_err, sizeof g_err, "notifications of the companion app are off");
		return;
	}
	/* not unlocked yet, being updated, system busy */
	job.out[strcspn(job.out, "\r\n")] = 0;
	snprintf(g_err, sizeof g_err, "%.90s", job.out[0] ? job.out : "no reply");
	if (!g_fails++)
		ng_log("companion: %s", g_err);
	g_retry_ms = now + 5000LL * (g_fails < 24 ? g_fails : 24);
	group *g = job_kind == JOB_SHOW ? group_of(job_uid) : NULL;
	if (g)
		g->dirty = 1;
	else if (job_kind == JOB_CARD)
		g_card_on = 0;
}

void comp_tick(long long now)
{
	if (poll_child(&job, now))
		job_done(now);
	if (poll_child(&web, now) && web.n)
		ng_log("companion: WebUI: %.200s", web.out);
	if (!comp_installed())
		return;
	if (g_wd < 0 && g_ifd >= 0 && (now >= g_rearm_ms || now < g_rearm_ms - 60000)) {
		/* the app makes the directory with its first answer */
		g_rearm_ms = now + 1000;
		g_wd = inotify_add_watch(g_ifd, NG_ANSWERS, IN_CLOSE_WRITE | IN_ONLYDIR);
		if (g_wd >= 0)
			scan_answers(now);
	}
	if (now - g_prune_ms >= 2000 || now < g_prune_ms) {
		g_prune_ms = now;
		prune(now);
	}
	if (job.pid > 0 || (now < g_retry_ms && now > g_retry_ms - 300000))
		return;
	for (int i = 0; i < G_MAX; i++) {
		group *g = &G[i];
		if (!g->uid)
			continue;
		if (!open_count(g)) {
			g->dirty = 0;
			if (!g->shown)
				continue;
			send_cancel(g, now);
			return;
		}
		if (g->dirty && (now >= g->due_ms || now < g->due_ms - 60000)) {
			send_show(g, now);
			return;
		}
	}
	if (!g_pol.status_card) {
		if (g_card_on) {
			g_card_on = 0;
			start_job(JOB_CANCEL, 0, CALL "status --arg off 2>&1", now);
		}
		return;
	}
	if (now - g_d.start_ms < 5000 || (now - g_look_ms < 3000 && now >= g_look_ms))
		return;
	g_look_ms = now;
	const uint32_t *l;
	int total, rules, used = top_uids(&l) > 0;
	pol_counts(&total, &rules);
	if (card_due(card_state(), rules, used, now))
		send_card(card_state(), rules, used, now);
}

/* shutting down: nothing on screen may claim protection. Not waited for. */
void comp_stop(void)
{
	sbuf c;
	int fd = -1;
	if (!comp_installed())
		return;
	end_child(&job);
	sb_init(&c);
	if (g_card_on)
		sb_puts(&c, NG_CONTENT " call --uri content://" NG_COMPANION
		            " --method status --arg off;");
	for (int i = 0; i < G_MAX; i++)
		if (G[i].uid && G[i].shown)
			sb_printf(&c, NG_CONTENT " call --uri content://" NG_COMPANION
			              " --method cancel --arg '%s';", G[i].pkg);
	if (c.len && spawn_sh(c.b, &fd) > 0)
		close(fd);
	sb_free(&c);
	g_card_on = 0;
}

void comp_clear(void)
{
	for (int i = 0; i < G_MAX; i++)
		G[i].n = G[i].over = G[i].dirty = 0; /* the tick cancels what is shown */
}

/* the uid went to another app: its questions were the old one's */
void comp_forget_app(uint32_t app_id)
{
	for (int i = 0; i < G_MAX; i++)
		if (ng_same_app(G[i].uid, app_id)) {
			G[i].n = G[i].over = G[i].dirty = 0;
			pol_name_of_uid(G[i].uid, G[i].pkg, sizeof G[i].pkg);
		}
}

/* the WebUI answered a held lookup without a rule ("Not now") */
void comp_forget(uint32_t uid, const char *host)
{
	group *g = uid ? group_of(uid) : NULL;
	for (int i = 0; g && i < g->n; i++)
		if (!strcmp(g->d[i].name, host)) {
			g->d[i].hush = 1;
			g->d[i].last_ms = now_ms();
			if (g->shown && open_count(g))
				redraw(g, now_ms());
		}
}

/* ---- API ---- */

void comp_asks_json(sbuf *o, uint32_t uid)
{
	long long now = now_ms();
	int first = 1;
	sb_puts(o, "{\"ok\":true,\"asks\":[");
	for (int i = 0; i < G_MAX; i++) {
		const group *g = &G[i];
		if (!g->uid || !open_count(g) || !ng_uid_match(g->uid, uid))
			continue;
		sb_printf(o, "%s{\"uid\":%u,\"pkg\":\"%s\",\"over\":%d,\"dests\":[",
		          first ? "" : ",", g->uid, g->pkg, g->over);
		first = 0;
		int k = 0;
		for (int d = 0; d < g->n; d++)
			if (!g->d[d].hush)
				sb_printf(o, "%s{\"dest\":\"%s\",\"is_ip\":%s,\"age_ms\":%lld}",
				          k++ ? "," : "", g->d[d].name,
				          g->d[d].is_ip ? "true" : "false",
				          now - g->d[d].last_ms);
		sb_puts(o, "]}");
	}
	sb_puts(o, "]}");
}

/* {"pkg":..,"decision":"allow|deny|later","dests":[..]}: only the addresses
 * the page listed, and only those that are still open questions */
int comp_answer(uint32_t uid, const char *decision, jval *dests, sbuf *o)
{
	group *g = uid && uid != NG_UID_NONE ? group_of(uid) : NULL;
	int later = decision && !strcmp(decision, "later");
	int allow = decision && !strcmp(decision, "allow");
	if (!decision || (!later && !allow && strcmp(decision, "deny")) ||
	    !dests || dests->kind != 'A')
		return -1;
	int made = 0, applied = 0;
	long long now = now_ms();
	for (jval *v = dests->child; g && v; v = v->next) {
		if (v->kind != 'S' || !v->str)
			continue;
		if (later)
			comp_forget(uid, v->str);
		else
			made += decide(g, 0, v->str, allow, &applied);
	}
	if (made)
		policy_changed(1);
	if (g && !later) {
		g->over = 0;
		if (g->shown && open_count(g))
			redraw(g, now);
	}
	sb_printf(o, "{\"ok\":true,\"rules\":%d,\"applied\":%d}", made, applied);
	return 0;
}

/* The page Details asked for. A page goes to each id once; it is offered only
 * for a moment, so a WebUI opened later by hand starts where it always does.
 * Not taken away by the first reader: that could be an older WebUI still
 * alive in the background, and the one on screen would stay on Status. */
void comp_goto_json(sbuf *o)
{
	long long age = now_ms() - g_goto_ms;
	if (g_goto_ms && age >= 0 && age < 20000)
		sb_printf(o, "{\"id\":%lld,\"pkg\":\"%s\"}", g_goto_ms, g_goto);
	else
		sb_puts(o, "null");
}

void comp_json(sbuf *o)
{
	sb_printf(o, "\"companion\":{\"installed\":%s,\"notify\":\"%s\","
	             "\"status_card\":%s,\"error\":\"",
	          comp_installed() ? "true" : "false", notify_name(g_pol.notify),
	          g_pol.status_card ? "true" : "false");
	sb_putsz(o, g_err);
	sb_puts(o, "\"}");
}

const char *notify_name(int n)
{
	return n == NOTIFY_OFF ? "off" : n == NOTIFY_ASK ? "ask" : "all";
}

int notify_parse(const char *s)
{
	return !s ? -1 : !strcmp(s, "off") ? NOTIFY_OFF : !strcmp(s, "ask") ? NOTIFY_ASK
	     : !strcmp(s, "all") ? NOTIFY_ALL : -1;
}
