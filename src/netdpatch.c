/* SPDX-License-Identifier: GPL-2.0
 * netdpatch.c — the netd overlay, made on the phone from its own netd.
 *
 * Some netd builds link their chains into filter OUTPUT ahead of the DD
 * anchor, and each iptablesRestore of theirs moves them there again
 * (Honor: "-I OUTPUT -j %s"). The overlay neutralizes exactly those
 * templates with a replacement of the same length, so the link fails
 * through netd's own checked error path and nothing else changes. Which
 * templates a netd has depends on the ROM; a profile lists them and every
 * one of them must occur exactly once. A netd that matches no profile gets
 * no overlay: that is the right answer for a netd that only appends its
 * chains (AOSP "-A %s -j %s", Samsung), the watchdog keeps DD first there.
 *
 * The input may already be our overlay: a module update reads
 * /system/bin/netd while the previous overlay is mounted on it. Every
 * replacement present once and no original means exactly that, and the
 * reverse replacement gives back the stock bytes (unique, same length).
 *
 * Used by customize.sh (install) and post-fs-data.sh (every boot, before
 * the modules are mounted, so an OTA's new netd never runs under an overlay
 * made from the old one). The running netd is checked through
 * /proc/<pid>/exe for the status.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* memmem */
#endif
#include "ng.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct np_sub { const char *from, *to; };
struct np_profile { const char *name; const struct np_sub *subs; int n; };

/* Honor MagicOS netd: the two inserts that put its chains on top of filter
 * OUTPUT, and the format the jump commands are built from */
static const struct np_sub honor_subs[] = {
	{ "-I OUTPUT -j %s",             "-X OUTPUT -j %s" },
	{ "-I OUTPUT -j honor_firewall", "-X OUTPUT -j honor_firewall" },
	{ "%s OUTPUT -j %s",             "%s OUTPUT -J %s" },
};

static const struct np_profile profiles[] = {
	{ "honor", honor_subs, (int)(sizeof honor_subs / sizeof honor_subs[0]) },
};
#define N_PROFILES ((int)(sizeof profiles / sizeof profiles[0]))
#define NP_MAX_SUBS 8

/* non-overlapping occurrences, like Python's bytes.count() */
static int count_of(const unsigned char *b, size_t n, const char *pat)
{
	size_t pl = strlen(pat);
	int c = 0;
	for (size_t i = 0; pl && i + pl <= n;) {
		const unsigned char *p = memmem(b + i, n - i, pat, pl);
		if (!p)
			break;
		c++;
		i = (size_t)(p - b) + pl;
	}
	return c;
}

static void replace_once(unsigned char *b, size_t n, const char *from, const char *to)
{
	size_t l = strlen(from);
	unsigned char *p = memmem(b, n, from, l);
	if (p)
		memcpy(p, to, l);
}

/* Classify a netd image. Returns NP_STOCK / NP_PATCHED with *prof set, or
 * NP_UNKNOWN with a reason in why (which profile came closest). */
static int classify(const unsigned char *b, size_t n, const struct np_profile **prof,
                    char *why, size_t wn)
{
	int best = 0, best_n = 0;
	const char *best_name = NULL;
	*prof = NULL;
	for (int p = 0; p < N_PROFILES; p++) {
		const struct np_profile *pr = &profiles[p];
		int stock = 1, patched = 1, seen = 0;
		for (int i = 0; i < pr->n; i++) {
			int cf = count_of(b, n, pr->subs[i].from);
			int ct = count_of(b, n, pr->subs[i].to);
			stock &= cf == 1 && ct == 0;
			patched &= cf == 0 && ct == 1;
			seen += cf > 0 || ct > 0;
		}
		if (stock || patched) {
			*prof = pr;
			return stock ? NP_STOCK : NP_PATCHED;
		}
		if (seen > best) {
			best = seen;
			best_n = pr->n;
			best_name = pr->name;
		}
	}
	if (why) {
		if (best_name)
			snprintf(why, wn, "%d of the %d templates of profile %s (another netd build)",
			         best, best_n, best_name);
		else
			snprintf(why, wn, "none of the known templates");
	}
	return NP_UNKNOWN;
}

/* differing bytes a profile makes: the overlay must differ by exactly these */
static size_t profile_delta(const struct np_profile *pr)
{
	size_t d = 0;
	for (int i = 0; i < pr->n; i++)
		for (size_t j = 0; pr->subs[i].from[j]; j++)
			d += pr->subs[i].from[j] != pr->subs[i].to[j];
	return d;
}

static int write_out(const char *out, const unsigned char *b, size_t n, int *unchanged)
{
	char *cur = NULL;
	size_t cl = 0;
	*unchanged = 0;
	if (read_file(out, &cur, &cl) == 0) {
		*unchanged = cl == n && !memcmp(cur, b, n);
		free(cur);
		if (*unchanged)
			return 0;
	}
	char tmp[600];
	snprintf(tmp, sizeof tmp, "%s.tmp", out);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
	if (fd < 0)
		return -1;
	size_t off = 0;
	while (off < n) {
		ssize_t w = write(fd, b + off, n - off);
		if (w <= 0) {
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += (size_t)w;
	}
	if (fsync(fd) < 0 || close(fd) < 0 || rename(tmp, out) < 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

int ng_netd_patch(const char *in, const char *out, char *msg, size_t mn)
{
	unsigned char *b = NULL;
	size_t n = 0;
	char why[160];
	const struct np_profile *pr;
	if (read_file(in, (char **)&b, &n) < 0) {
		snprintf(msg, mn, "cannot read %s: %s", in, strerror(errno));
		return NPR_ERROR;
	}
	if (n < 4 || memcmp(b, "\177ELF", 4)) {
		snprintf(msg, mn, "%s is not an ELF file", in);
		free(b);
		return NPR_ERROR;
	}
	int st = classify(b, n, &pr, why, sizeof why);
	if (st == NP_UNKNOWN) {
		snprintf(msg, mn, "not recognized: %s", why);
		free(b);
		return NPR_UNKNOWN;
	}
	/* stock: the input itself; patched input: recover it */
	unsigned char *stock = malloc(n), *ovl = malloc(n);
	if (!stock || !ovl) {
		snprintf(msg, mn, "out of memory");
		free(b), free(stock), free(ovl);
		return NPR_ERROR;
	}
	memcpy(stock, b, n);
	if (st == NP_PATCHED)
		for (int i = 0; i < pr->n; i++)
			replace_once(stock, n, pr->subs[i].to, pr->subs[i].from);
	memcpy(ovl, stock, n);
	for (int i = 0; i < pr->n; i++)
		replace_once(ovl, n, pr->subs[i].from, pr->subs[i].to);

	/* the overlay is what it claims to be: the profile's templates
	 * replaced, every other byte the stock one */
	const struct np_profile *p1 = NULL, *p2 = NULL;
	size_t diff = 0;
	for (size_t i = 0; i < n; i++)
		diff += stock[i] != ovl[i];
	int ok = classify(stock, n, &p1, NULL, 0) == NP_STOCK && p1 == pr &&
	         classify(ovl, n, &p2, NULL, 0) == NP_PATCHED && p2 == pr &&
	         diff == profile_delta(pr);
	if (!ok) {
		snprintf(msg, mn, "verification failed (profile %s, %zu bytes differ)", pr->name, diff);
		free(b), free(stock), free(ovl);
		return NPR_ERROR;
	}
	int rc = NPR_OK, unchanged = 0;
	if (out && write_out(out, ovl, n, &unchanged) < 0) {
		snprintf(msg, mn, "cannot write %s: %s", out, strerror(errno));
		rc = NPR_ERROR;
	} else if (!out) {
		snprintf(msg, mn, "%s: profile %s", st == NP_PATCHED ? "overlay" : "stock", pr->name);
	} else {
		snprintf(msg, mn, "patched: profile %s, %d templates, %zu bytes changed%s%s",
		         pr->name, pr->n, diff,
		         st == NP_PATCHED ? ", input was already the overlay" : "",
		         unchanged ? ", overlay unchanged" : "");
	}
	free(b), free(stock), free(ovl);
	return rc;
}

int ng_netd_classify(const char *path, char *profile, size_t pn)
{
	unsigned char *b = NULL;
	size_t n = 0;
	const struct np_profile *pr;
	if (profile && pn)
		profile[0] = 0;
	if (read_file(path, (char **)&b, &n) < 0)
		return NP_ERROR;
	int st = classify(b, n, &pr, NULL, 0);
	if (pr && profile)
		snprintf(profile, pn, "%s", pr->name);
	free(b);
	return st;
}

/* "netd":{"running":"overlay|stock|unknown|?","profile":"..","pid":N,
 *         "install":"<what customize.sh / post-fs-data.sh recorded>"}
 * The running binary is judged once per netd pid (reading it costs ~1 ms). */
void netd_status_json(sbuf *o)
{
	static long cached_pid = -1;
	static int cached_st = NP_ERROR;
	static char cached_prof[16];
	long pid = 0;
	FILE *f = fopen("/data/misc/net/netd_pid", "r");
	if (f) {
		if (fscanf(f, "%ld", &pid) != 1)
			pid = 0;
		fclose(f);
	}
	if (pid != cached_pid) {
		char exe[64];
		snprintf(exe, sizeof exe, "/proc/%ld/exe", pid);
		cached_st = pid > 0 ? ng_netd_classify(exe, cached_prof, sizeof cached_prof)
		                    : NP_ERROR;
		cached_pid = pid;
	}
	static const char *nm[] = { "?", "stock", "overlay", "unknown" };
	char *rec = NULL;
	size_t rl = 0;
	if (read_file(NG_NETD_STATE, &rec, &rl) == 0) {
		while (rl && (rec[rl - 1] == '\n' || rec[rl - 1] == '\r'))
			rec[--rl] = 0;
	}
	sb_printf(o, "\"netd\":{\"running\":\"%s\",\"profile\":\"", nm[cached_st]);
	sb_putsz(o, cached_prof);
	sb_printf(o, "\",\"pid\":%ld,\"install\":\"", pid);
	sb_putsz(o, rec ? rec : "");
	sb_puts(o, "\"}");
	free(rec);
}
