/* SPDX-License-Identifier: GPL-2.0
 * persist.c — keep the user's settings across reboots (crashes included)
 * while every cold boot still starts offline.
 *
 * mount_netgate.sh hides the real files under tmpfs so a cold boot always
 * reads the pinned radio state (airplane on, WiFi/data off). Without more,
 * every other setting changed during the session would be lost. This file
 * carries each change to disk as soon as Android writes it:
 *
 *  settings_{global,secure,system}.xml
 *    The provider writes <name>.new and fails to rename it over the bound
 *    base (EBUSY). On every such flush we validate the document and write
 *    <name>.bak atomically (tmp + fsync + rename + dir fsync); for global
 *    the radio keys are pinned first. AtomicFile.openRead() on the next
 *    boot renames .bak over the base before reading (verified in this
 *    ROM's framework.jar), so whatever reboot comes next, clean or not,
 *    starts from the latest session state with the radios off. The tmpfs
 *    shadow gets the unpinned content too: a framework restart without a
 *    reboot re-reads it and must see the session as it was.
 *  persistent_properties
 *    /data/property is covered by tmpfs, so init's tmp + rename succeeds
 *    there; the real directory stays reachable through a private alias
 *    bind (/dev/netgate/real_property) and gets the file atomically, with
 *    persist.radio.airplane_mode_on pinned to true.
 *  settings_global.xml.fallback
 *    The provider's daily copy of the (shadowed) base, used only if the
 *    base fails to parse: re-pinned whenever it is rewritten.
 *
 * Paths go through /proc/1/root: the binds and the alias live in init's
 * mount namespace, whatever namespace the daemon was started in.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>

enum { PT_GLOBAL, PT_SECURE, PT_SYSTEM, PT_PROP, PT_FALLBACK, PT_N };
static const char *pt_name[PT_N] = { "global", "secure", "system",
                                     "persistent_properties", "global_fallback" };

static struct {
	int dirty;
	long long due_ms;          /* earliest time to act */
	int tries;                 /* consecutive failures */
	long long ok_ms;           /* wall clock of the last successful write */
	int force;                 /* an event said it was written: re-read */
	long long seen_mtime_ns;   /* source already handled */
	long long seen_size;
	unsigned long long seen_ino;
	char err[80];
} T[PT_N];

static char g_users[512] = "/proc/1/root/data/system/users/0";
static char g_pdir[512] = "/proc/1/root/data/property";
static char g_preal[512] = "/proc/1/root/dev/netgate/real_property";
static char g_mounts[256] = "/proc/1/mounts";
static int g_test;             /* unit tests: skip the mount checks */
static int g_ifd = -1, g_wd_users = -1, g_wd_pdir = -1;
static long long g_rearm_ms, g_rescan_ms;

void persist_set_paths(const char *users, const char *pdir, const char *preal,
                       int test_mode)
{
	snprintf(g_users, sizeof g_users, "%s", users);
	snprintf(g_pdir, sizeof g_pdir, "%s", pdir);
	snprintf(g_preal, sizeof g_preal, "%s", preal);
	g_test = test_mode;
	memset(T, 0, sizeof T);
}

static long long wall_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* the module's shadow for this target is mounted in init's namespace */
static int bound(const char *mountpoint, const char *fstype)
{
	if (g_test)
		return 1;
	FILE *f = fopen(g_mounts, "r");
	if (!f)
		return 0;
	char ln[512], pat[160];
	snprintf(pat, sizeof pat, " %s %s ", mountpoint, fstype);
	int hit = 0;
	while (!hit && fgets(ln, sizeof ln, f))
		hit = strstr(ln, pat) != NULL;
	fclose(f);
	return hit;
}

static int seen(int k, const struct stat *st)
{
	long long t = st->st_mtim.tv_sec * 1000000000LL + st->st_mtim.tv_nsec;
	return !T[k].force && t == T[k].seen_mtime_ns && st->st_size == T[k].seen_size &&
	       (unsigned long long)st->st_ino == T[k].seen_ino;
}

static void set_seen(int k, const struct stat *st)
{
	T[k].seen_mtime_ns = st->st_mtim.tv_sec * 1000000000LL + st->st_mtim.tv_nsec;
	T[k].seen_size = st->st_size;
	T[k].seen_ino = (unsigned long long)st->st_ino;
}

static int set_err(int k, const char *e)
{
	snprintf(T[k].err, sizeof T[k].err, "%s", e);
	return -1;
}

/* dir/name already holds exactly these bytes: nothing to write (and no
 * event to echo back) */
static int file_equals(const char *dir, const char *name, const void *buf, size_t len)
{
	char path[700];
	snprintf(path, sizeof path, "%s/%s", dir, name);
	char *cur = NULL;
	size_t n = 0;
	if (read_file(path, &cur, &n) < 0)
		return 0;
	int eq = n == len && !memcmp(cur, buf, len);
	free(cur);
	return eq;
}

static int same_dev(const char *a, const char *b)
{
	struct stat sa, sb;
	return stat(a, &sa) == 0 && stat(b, &sb) == 0 && sa.st_dev == sb.st_dev;
}

/* <0 error (retry), 0 nothing to do, 1 written */
static int do_settings(int k)
{
	static const char *nm[] = { "global", "secure", "system" };
	char mp[96], src[640], shadow[640], bakname[64];
	snprintf(mp, sizeof mp, "/data/system/users/0/settings_%s.xml", nm[k]);
	if (!bound(mp, "tmpfs"))
		return 0; /* not shadowed: the provider persists on its own */
	snprintf(src, sizeof src, "%s/settings_%s.xml.new", g_users, nm[k]);
	snprintf(shadow, sizeof shadow, "%s/settings_%s.xml", g_users, nm[k]);
	snprintf(bakname, sizeof bakname, "settings_%s.xml.bak", nm[k]);
	struct stat st, st2;
	if (stat(src, &st) != 0)
		return 0; /* no flush since the bind */
	if (seen(k, &st))
		return 0;
	char *raw = NULL;
	size_t n = 0;
	if (read_file(src, &raw, &n) < 0)
		return set_err(k, "read .new");
	if (stat(src, &st2) != 0 || st2.st_size != (off_t)n ||
	    st2.st_mtim.tv_sec != st.st_mtim.tv_sec || st2.st_mtim.tv_nsec != st.st_mtim.tv_nsec) {
		free(raw);
		return set_err(k, ".new changed while reading");
	}
	unsigned char *pinned = NULL;
	size_t pn = 0;
	int r = ng_abx_pin_buf((unsigned char *)raw, n, k == PT_GLOBAL ? NG_ABX_PIN : 0,
	                       &pinned, &pn);
	if (r < 0) {
		free(raw);
		return set_err(k, r == -3 ? "no airplane_mode_on" : "incomplete .new");
	}
	const void *disk = pinned ? (void *)pinned : (void *)raw;
	size_t dn = pinned ? pn : n;
	int rc = file_equals(g_users, bakname, disk, dn) ? 0 :
	         ng_write_atomic_at(g_users, bakname, disk, dn, (int)st.st_uid,
	                            (int)st.st_gid, (int)(st.st_mode & 07777));
	if (rc < 0) {
		free(pinned);
		free(raw);
		return set_err(k, "write .bak");
	}
	/* shadow = the session as the provider has it (unpinned). Write only
	 * into the tmpfs copy: if the bind vanished, the path is the real file
	 * and an unpinned in-place write there is exactly what must not happen */
	int fd = open(shadow, O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		struct stat sf;
		/* .new sits on /data; the shadow must not */
		if (fstat(fd, &sf) == 0 && (g_test || sf.st_dev != st.st_dev)) {
			size_t off = 0;
			while (off < n) {
				ssize_t w = pwrite(fd, raw + off, n - off, (off_t)off);
				if (w <= 0)
					break;
				off += (size_t)w;
			}
			if (off == n)
				(void)ftruncate(fd, (off_t)n);
		}
		close(fd);
	}
	free(pinned);
	free(raw);
	set_seen(k, &st);
	return 1;
}

static int do_prop(void)
{
	const int k = PT_PROP;
	if (!bound("/data/property", "tmpfs"))
		return 0;
	/* the alias must be the real directory on /data, not the tmpfs */
	if (!g_test && (!same_dev(g_preal, g_users) || same_dev(g_preal, g_pdir)))
		return set_err(k, "real_property alias missing");
	char src[640];
	snprintf(src, sizeof src, "%s/persistent_properties", g_pdir);
	struct stat st;
	if (stat(src, &st) != 0)
		return 0;
	if (seen(k, &st))
		return 0;
	char *raw = NULL;
	size_t n = 0;
	if (read_file(src, &raw, &n) < 0)
		return set_err(k, "read tmpfs copy");
	unsigned char *out = NULL;
	size_t on = 0;
	int r = ng_prop_pin_buf((unsigned char *)raw, n, &out, &on);
	if (r < 0) {
		free(raw);
		return set_err(k, "malformed persistent_properties");
	}
	const void *disk = out ? (void *)out : (void *)raw;
	size_t dn = out ? on : n;
	int rc = file_equals(g_preal, "persistent_properties", disk, dn) ? 0 :
	         ng_write_atomic_at(g_preal, "persistent_properties", disk, dn,
	                            (int)st.st_uid, (int)st.st_gid, 0600);
	free(out);
	free(raw);
	if (rc < 0)
		return set_err(k, "write real file");
	set_seen(k, &st);
	return 1;
}

static int do_fallback(void)
{
	const int k = PT_FALLBACK;
	if (!bound("/data/system/users/0/settings_global.xml", "tmpfs"))
		return 0;
	char src[640];
	snprintf(src, sizeof src, "%s/settings_global.xml.fallback", g_users);
	struct stat st;
	if (stat(src, &st) != 0)
		return 0;
	if (seen(k, &st))
		return 0;
	char *raw = NULL;
	size_t n = 0;
	if (read_file(src, &raw, &n) < 0)
		return set_err(k, "read .fallback");
	unsigned char *out = NULL;
	size_t on = 0;
	int r = ng_abx_pin_buf((unsigned char *)raw, n, NG_ABX_PIN, &out, &on);
	free(raw);
	if (r < 0)
		return set_err(k, "incomplete .fallback");
	if (r > 0) {
		int rc = ng_write_atomic_at(g_users, "settings_global.xml.fallback", out, on,
		                            (int)st.st_uid, (int)st.st_gid,
		                            (int)(st.st_mode & 07777));
		free(out);
		if (rc < 0)
			return set_err(k, "write .fallback");
		if (stat(src, &st) != 0)
			return 0;
	}
	set_seen(k, &st);
	return r > 0;
}

static int run_target(int k)
{
	switch (k) {
	case PT_GLOBAL: case PT_SECURE: case PT_SYSTEM: return do_settings(k);
	case PT_PROP: return do_prop();
	case PT_FALLBACK: return do_fallback();
	}
	return 0;
}

static void rearm(void)
{
	if (g_ifd < 0)
		return;
	/* re-adding returns the same watch for the same inode and a fresh one
	 * after the tmpfs cover was re-created */
	int *wd[2] = { &g_wd_users, &g_wd_pdir };
	const char *path[2] = { g_users, g_pdir };
	for (int i = 0; i < 2; i++) {
		int w = inotify_add_watch(g_ifd, path[i], IN_CLOSE_WRITE | IN_MOVED_TO);
		if (w < 0 || w == *wd[i])
			continue;
		/* the path now resolves elsewhere (cover mounted or rebuilt):
		 * stop listening to the old directory, or our own writes into
		 * the real one would come back as events */
		if (*wd[i] >= 0)
			inotify_rm_watch(g_ifd, *wd[i]);
		*wd[i] = w;
	}
}

int persist_init(void)
{
	if (g_ifd >= 0)
		return g_ifd;
	g_ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	rearm();
	for (int k = 0; k < PT_N; k++) { /* catch up with anything written before us */
		T[k].dirty = 1;
		T[k].due_ms = 0;
	}
	return g_ifd;
}

int persist_fd(void) { return g_ifd; }

static void mark(int k, long long now, int force)
{
	if (!T[k].dirty) {
		T[k].dirty = 1;
		T[k].tries = 0;
	}
	T[k].force |= force;
	T[k].due_ms = now + 100; /* let a burst of flushes settle */
}

void persist_on_event(void)
{
	char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
	long long now = now_ms();
	for (;;) {
		ssize_t r = read(g_ifd, buf, sizeof buf);
		if (r <= 0)
			break;
		for (char *p = buf; p < buf + r;) {
			struct inotify_event *e = (struct inotify_event *)p;
			p += sizeof *e + e->len;
			if (e->mask & (IN_IGNORED | IN_UNMOUNT | IN_Q_OVERFLOW)) {
				if (e->mask & IN_IGNORED) {
					if (e->wd == g_wd_users) g_wd_users = -1;
					if (e->wd == g_wd_pdir) g_wd_pdir = -1;
				}
				for (int k = 0; k < PT_N; k++)
					mark(k, now, 0);
				g_rearm_ms = 0;
				continue;
			}
			if (!e->len)
				continue;
			if (e->wd == g_wd_users) {
				if (!strcmp(e->name, "settings_global.xml.new")) mark(PT_GLOBAL, now, 1);
				else if (!strcmp(e->name, "settings_secure.xml.new")) mark(PT_SECURE, now, 1);
				else if (!strcmp(e->name, "settings_system.xml.new")) mark(PT_SYSTEM, now, 1);
				else if (!strcmp(e->name, "settings_global.xml.fallback")) mark(PT_FALLBACK, now, 0);
			} else if (e->wd == g_wd_pdir && !strcmp(e->name, "persistent_properties")) {
				mark(PT_PROP, now, 1);
			}
		}
	}
}

void persist_tick(long long now)
{
	if (now - g_rearm_ms >= 5000) {
		g_rearm_ms = now;
		rearm();
	}
	if (now - g_rescan_ms >= 30000) { /* belt and braces for lost events */
		g_rescan_ms = now;
		for (int k = 0; k < PT_N; k++)
			if (!T[k].dirty)
				mark(k, now, 0);
	}
	for (int k = 0; k < PT_N; k++) {
		if (!T[k].dirty || now < T[k].due_ms)
			continue;
		int r = run_target(k);
		if (r >= 0) {
			T[k].dirty = 0;
			T[k].force = 0;
			T[k].tries = 0;
			T[k].err[0] = 0;
			if (r > 0)
				T[k].ok_ms = wall_ms();
			continue;
		}
		/* a writer was mid-flight or the disk said no: back off */
		T[k].tries++;
		T[k].due_ms = now + (T[k].tries < 5 ? 200LL * T[k].tries : 5000);
		if (T[k].tries == 5)
			ng_log("persist: %s keeps failing: %s", pt_name[k], T[k].err);
	}
}

/* write everything pending now (shutdown, ctl) */
void persist_flush(void)
{
	for (int k = 0; k < PT_N; k++) {
		T[k].dirty = 1;
		T[k].due_ms = 0;
	}
	persist_tick(now_ms());
}

/* targets still waiting for a successful write */
int persist_pending(void)
{
	int n = 0;
	for (int k = 0; k < PT_N; k++)
		n += T[k].dirty;
	return n;
}

void persist_json(sbuf *o)
{
	sb_puts(o, "\"persist\":{");
	for (int k = 0; k < PT_N; k++) {
		sb_printf(o, "%s\"%s\":{\"ok_ms\":%lld,\"pending\":%s,\"err\":\"", k ? "," : "",
		          pt_name[k], T[k].ok_ms, T[k].dirty ? "true" : "false");
		sb_putsz(o, T[k].err);
		sb_puts(o, "\"}");
	}
	sb_puts(o, "}");
}
