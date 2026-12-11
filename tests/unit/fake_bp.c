/* fake_bp.c — in-memory stand-in for the BPF map syscalls (bp.c) so the
 * policy plane, DNS gate and API run on the build host. Iteration order
 * is insertion order; a missing key restarts at the first entry, like the
 * kernel's GET_NEXT_KEY. */
#include "ng.h"
#include "fake_bp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef struct {
	const char *name;
	size_t ks, vs;
	size_t max;
	uint8_t *keys, *vals;
	size_t n, cap;
	long dels;
} fmap;

static fmap maps[] = {
	{ "flags", 4, sizeof(struct ng_flags), 1 },
	{ "pol4", sizeof(struct ng_key4), sizeof(struct ng_verdict), 32768 },
	{ "pol6", sizeof(struct ng_key6), sizeof(struct ng_verdict), 32768 },
	{ "uid_action", 4, sizeof(struct ng_uid_act), 8192 },
	{ "cidr4", sizeof(struct ng_lpm4), sizeof(struct ng_verdict), 4096 },
	{ "cidr6", sizeof(struct ng_lpm6), sizeof(struct ng_verdict), 4096 },
	{ "exempt", 8, 4, 64 },
	{ "hcount", 4, 8, 4 },
	{ "dns_port", 4, sizeof(struct ng_port_owner), 16384 },
	{ "recent", sizeof(struct ng_recent_key), 8, 16384 },
	{ "stats", 4, sizeof(struct ng_stats), 8192 },
	{ "rhits", 4, 8, 16384 },
	{ "eq", 4, sizeof(struct ng_event), NG_EQ_SLOTS },
	{ "eq_wpos", 4, 8, 1 },
	{ "flows", sizeof(struct ng_flow_key), sizeof(struct ng_flow), NG_FLOW_MAX },
};
#define NMAPS (sizeof maps / sizeof maps[0])

static fmap *find(const char *name)
{
	for (size_t i = 0; i < NMAPS; i++)
		if (!strcmp(maps[i].name, name))
			return &maps[i];
	return NULL;
}

static void grow(fmap *m, size_t need)
{
	if (need <= m->cap)
		return;
	size_t c = m->cap ? m->cap * 2 : 16;
	while (c < need)
		c *= 2;
	m->keys = realloc(m->keys, c * m->ks);
	m->vals = realloc(m->vals, c * m->vs);
	m->cap = c;
}

static long idx_of(fmap *m, const void *k)
{
	for (size_t i = 0; i < m->n; i++)
		if (!memcmp(m->keys + i * m->ks, k, m->ks))
			return (long)i;
	return -1;
}

void *fake_bp_ptr(const char *name, const void *k)
{
	fmap *m = find(name);
	if (!m)
		return NULL;
	long i = idx_of(m, k);
	return i < 0 ? NULL : m->vals + (size_t)i * m->vs;
}

size_t fake_bp_count(const char *name)
{
	fmap *m = find(name);
	return m ? m->n : 0;
}

void fake_bp_reset(void)
{
	for (size_t i = 0; i < NMAPS; i++)
		maps[i].n = 0;
}

int fake_xt_ready = 1;
int bp_xt_ready(void) { return fake_xt_ready; }
int bp_count_named(const char *cgroup_path) { (void)cgroup_path; return NG_CGROUP_PROGS; }

int bp_update(const char *name, const void *k, const void *v)
{
	fmap *m = find(name);
	if (!m) {
		errno = ENOENT;
		return -1;
	}
	long i = idx_of(m, k);
	if (i < 0) {
		if (m->n >= m->max) {
			errno = E2BIG;
			return -1;
		}
		grow(m, m->n + 1);
		i = (long)m->n++;
		memcpy(m->keys + (size_t)i * m->ks, k, m->ks);
	}
	memcpy(m->vals + (size_t)i * m->vs, v, m->vs);
	return 0;
}

int bp_get(const char *name, const void *k, void *v)
{
	void *p = fake_bp_ptr(name, k);
	fmap *m = find(name);
	if (!p) {
		errno = ENOENT;
		return -1;
	}
	memcpy(v, p, m->vs);
	return 0;
}

int bp_delete(const char *name, const void *k)
{
	fmap *m = find(name);
	long i = m ? idx_of(m, k) : -1;
	if (i < 0) {
		errno = ENOENT;
		return -1;
	}
	size_t tail = m->n - (size_t)i - 1;
	memmove(m->keys + (size_t)i * m->ks, m->keys + (size_t)(i + 1) * m->ks, tail * m->ks);
	memmove(m->vals + (size_t)i * m->vs, m->vals + (size_t)(i + 1) * m->vs, tail * m->vs);
	m->n--;
	m->dels++;
	return 0;
}

long fake_bp_deletes(const char *name)
{
	fmap *m = find(name);
	return m ? m->dels : -1;
}

int fake_no_batch; /* tests: pretend the kernel has no batch map ops */

/* tests: empty one map / add a key known to be new (no duplicate scan) */
void fake_bp_clear(const char *name)
{
	fmap *m = find(name);
	if (m)
		m->n = 0;
}

int fake_bp_append(const char *name, const void *k, const void *v)
{
	fmap *m = find(name);
	if (!m || m->n >= m->max)
		return -1;
	grow(m, m->n + 1);
	memcpy(m->keys + m->n * m->ks, k, m->ks);
	memcpy(m->vals + m->n * m->vs, v, m->vs);
	m->n++;
	return 0;
}

int bp_dump(const char *name, void *keys, void *vals, int max, size_t ks, size_t vs)
{
	fmap *m = find(name);
	if (!m || fake_no_batch)
		return -1;
	int n = (int)(m->n < (size_t)max ? m->n : (size_t)max);
	memcpy(keys, m->keys, (size_t)n * ks);
	memcpy(vals, m->vals, (size_t)n * vs);
	return n;
}

int bp_delete_many(const char *name, const void *keys, int n, size_t ks)
{
	int done = 0;
	for (int i = 0; i < n; i++)
		if (bp_delete(name, (const uint8_t *)keys + (size_t)i * ks) == 0)
			done++;
	return done;
}

int bp_next(const char *name, const void *k, void *nk)
{
	fmap *m = find(name);
	if (!m || !m->n)
		return -1;
	long i = k ? idx_of(m, k) : -1;
	size_t next = i < 0 ? 0 : (size_t)i + 1;
	if (next >= m->n)
		return -1;
	memcpy(nk, m->keys + next * m->ks, m->ks);
	return 0;
}
