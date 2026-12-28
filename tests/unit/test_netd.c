/* test_netd.c — the on-device netd overlay (src/netdpatch.c) on synthetic
 * netd images: a known netd gets exactly its templates replaced, an overlay
 * fed back in (module update) gives the same overlay, and a netd that does
 * not match a profile exactly gets none. */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; \
	printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
	printf("\n"); } } while (0)

static const char *dir;

/* an "ELF" with the given strings between filler, each NUL-terminated as
 * in .rodata */
static char *image(const char **strs, size_t *len)
{
	static char b[4096];
	size_t n = 0;
	memcpy(b, "\177ELF", 4);
	n = 4;
	for (int i = 0; strs[i]; i++) {
		n += (size_t)snprintf(b + n, sizeof b - n, "filler-%d", i) + 1;
		size_t l = strlen(strs[i]) + 1;
		memcpy(b + n, strs[i], l);
		n += l;
	}
	*len = n;
	return b;
}

static const char *put(const char *name, const char *b, size_t n)
{
	static char path[8][512];
	static int k;
	char *p = path[k++ % 8];
	snprintf(p, 512, "%s/%s", dir, name);
	FILE *f = fopen(p, "wb");
	fwrite(b, 1, n, f);
	fclose(f);
	return p;
}

static int same_file(const char *a, const char *b)
{
	char *x, *y;
	size_t xl, yl;
	if (read_file(a, &x, &xl) || read_file(b, &y, &yl))
		return 0;
	int eq = xl == yl && !memcmp(x, y, xl);
	free(x), free(y);
	return eq;
}

int main(int argc, char **argv)
{
	dir = argc > 1 ? argv[1] : ".";
	char msg[256], prof[16], out[512], out2[512];
	size_t n;

	printf("[netd overlay: known netd]\n");
	const char *stock_s[] = { "-I OUTPUT -j %s", "-A %s -j %s", "-I OUTPUT -j honor_firewall",
	                          "%s OUTPUT -j %s", NULL };
	const char *want_s[] = { "-X OUTPUT -j %s", "-A %s -j %s", "-X OUTPUT -j honor_firewall",
	                         "%s OUTPUT -J %s", NULL };
	char *b = image(stock_s, &n);
	const char *stock = put("netd.stock", b, n);
	b = image(want_s, &n);
	const char *want = put("netd.want", b, n);
	snprintf(out, sizeof out, "%s/netd.ovl", dir);
	unlink(out);
	int rc = ng_netd_patch(stock, out, msg, sizeof msg);
	CHECK(rc == NPR_OK && strstr(msg, "profile honor"), "stock netd patched (%d: %s)", rc, msg);
	CHECK(same_file(out, want), "the overlay differs from stock by the templates only");
	CHECK(ng_netd_classify(out, prof, sizeof prof) == NP_PATCHED && !strcmp(prof, "honor"),
	      "the overlay reads as our overlay");
	CHECK(ng_netd_classify(stock, prof, sizeof prof) == NP_STOCK, "the input reads as stock");
	rc = ng_netd_patch(stock, out, msg, sizeof msg);
	CHECK(rc == NPR_OK && strstr(msg, "overlay unchanged"), "same netd again: file untouched (%s)", msg);

	printf("[netd overlay: module update reads the mounted overlay]\n");
	snprintf(out2, sizeof out2, "%s/netd.ovl2", dir);
	unlink(out2);
	rc = ng_netd_patch(out, out2, msg, sizeof msg);
	CHECK(rc == NPR_OK && strstr(msg, "already the overlay"), "overlay as input (%d: %s)", rc, msg);
	CHECK(same_file(out2, want), "gives the same overlay");
	rc = ng_netd_patch(out, NULL, msg, sizeof msg);
	CHECK(rc == NPR_OK && !strncmp(msg, "overlay:", 8), "--check names an overlay (%s)", msg);

	printf("[netd overlay: other netd builds get none]\n");
	const char *samsung_s[] = { "-I OUTPUT -j %s", "-A %s -j %s", "-I OUTPUT 1 -j %s", NULL };
	b = image(samsung_s, &n);
	rc = ng_netd_patch(put("netd.samsung", b, n), out2, msg, sizeof msg);
	CHECK(rc == NPR_UNKNOWN && strstr(msg, "1 of the 3 templates"), "partial match (%d: %s)", rc, msg);
	const char *aosp_s[] = { "-A %s -j %s", NULL };
	b = image(aosp_s, &n);
	rc = ng_netd_patch(put("netd.aosp", b, n), out2, msg, sizeof msg);
	CHECK(rc == NPR_UNKNOWN && strstr(msg, "none of the known"), "no template (%d: %s)", rc, msg);
	const char *dup_s[] = { "-I OUTPUT -j %s", "-I OUTPUT -j %s", "-I OUTPUT -j honor_firewall",
	                        "%s OUTPUT -j %s", NULL };
	b = image(dup_s, &n);
	rc = ng_netd_patch(put("netd.dup", b, n), out2, msg, sizeof msg);
	CHECK(rc == NPR_UNKNOWN, "a template twice is not exactly once (%d: %s)", rc, msg);
	const char *mixed_s[] = { "-X OUTPUT -j %s", "-I OUTPUT -j honor_firewall",
	                          "%s OUTPUT -j %s", NULL };
	b = image(mixed_s, &n);
	rc = ng_netd_patch(put("netd.mixed", b, n), out2, msg, sizeof msg);
	CHECK(rc == NPR_UNKNOWN, "half stock, half overlay (%d: %s)", rc, msg);
	CHECK(same_file(out2, want), "a refused netd leaves an existing file alone");

	printf("[netd overlay: errors]\n");
	rc = ng_netd_patch(put("netd.txt", "#!/bin/sh\n", 10), out2, msg, sizeof msg);
	CHECK(rc == NPR_ERROR && strstr(msg, "not an ELF"), "not an ELF file (%d: %s)", rc, msg);
	snprintf(msg, sizeof msg, "%s/missing", dir);
	char missing[300];
	snprintf(missing, sizeof missing, "%s", msg);
	rc = ng_netd_patch(missing, out2, msg, sizeof msg);
	CHECK(rc == NPR_ERROR && strstr(msg, "cannot read"), "unreadable input (%d: %s)", rc, msg);
	snprintf(out2, sizeof out2, "%s/no/such/dir/netd", dir);
	rc = ng_netd_patch(stock, out2, msg, sizeof msg);
	CHECK(rc == NPR_ERROR && strstr(msg, "cannot write"), "unwritable output (%d: %s)", rc, msg);

	printf("%d checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
