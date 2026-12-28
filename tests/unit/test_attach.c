/* test_attach.c — cgroup attach / re-attach against a model of the kernel.
 *
 * Runs the real src/bp.c with syscall(bpf) replaced by the attach rules of
 * Linux 6.6 kernel/bpf/cgroup.c (__cgroup_bpf_attach, find_attach_entry):
 *   - a non-empty slot only takes an attach with the same flags, else EPERM;
 *   - without ALLOW_MULTI the new program replaces the old one;
 *   - with ALLOW_MULTI the same program twice is EINVAL.
 * netd is modelled as on the phone: plain attach (flags 0) of its own set at
 * every start, any refusal makes it exit.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>

#define syscall fake_syscall
#include "../../src/bp.c"
#undef syscall

static int fails, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; \
	printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
	printf("\n"); } } while (0)

void ng_log(const char *fmt, ...) { (void)fmt; }
void mon_push(const struct ng_event *e) { (void)e; }
int read_file(const char *p, char **o, size_t *l) { (void)p; (void)o; (void)l; return -1; }
int ng_possible_cpus(void) { return 1; }

/* ---- kernel model: program fd == id + FD0 ---- */
#define FD0 100000
enum { OURS = 100, STALE = 200, NETD = 300, OTHER = 400 };
static struct slot { uint32_t flags; int n; uint32_t id[8]; } slots[64];
static int n_attach, deny_attach;

static long k_attach(union bpf_attr *a)
{
	struct slot *s = &slots[a->attach_type];
	uint32_t id = a->attach_bpf_fd - FD0, fl = a->attach_flags;
	n_attach++;
	if (deny_attach) { errno = EPERM; return -1; }
	if (s->n && s->flags != fl) { errno = EPERM; return -1; }
	if (!(fl & BPF_F_ALLOW_MULTI)) {
		s->n = 0;
	} else {
		for (int i = 0; i < s->n; i++)
			if (s->id[i] == id) { errno = EINVAL; return -1; }
	}
	s->id[s->n++] = id;
	s->flags = fl;
	return 0;
}

long fake_syscall(long nr, ...)
{
	va_list ap;
	va_start(ap, nr);
	int cmd = va_arg(ap, int);
	union bpf_attr *a = va_arg(ap, union bpf_attr *);
	va_end(ap);
	switch (cmd) {
	case BPF_PROG_ATTACH:
		return k_attach(a);
	case BPF_PROG_DETACH: {
		struct slot *s = &slots[a->attach_type];
		for (int i = 0; i < s->n; i++)
			if (s->id[i] == a->attach_bpf_fd - FD0) {
				memmove(&s->id[i], &s->id[i + 1], (size_t)(s->n - i - 1) * sizeof s->id[0]);
				s->n--;
				return 0;
			}
		errno = ENOENT;
		return -1;
	}
	case BPF_PROG_QUERY: {
		struct slot *s = &slots[a->query.attach_type];
		memcpy((void *)(uintptr_t)a->query.prog_ids, s->id, (size_t)s->n * sizeof s->id[0]);
		a->query.prog_cnt = (uint32_t)s->n;
		return 0;
	}
	case BPF_PROG_GET_FD_BY_ID:
		return (long)a->prog_id + FD0;
	case BPF_OBJ_GET_INFO_BY_FD: {
		struct bpf_prog_info *pi = (void *)(uintptr_t)a->info.info;
		uint32_t id = a->info.bpf_fd - FD0;
		strcpy(pi->name, id < NETD ? "netgate" : "other");
		return 0;
	}
	}
	errno = EINVAL;
	return -1;
}

static const char *CG = "/sys/fs/cgroup";
#define ALL ((1 << NG_CGROUP_PROGS) - 1)

/* a fresh daemon process: its programs are loaded, nothing attached */
static void load(int base)
{
	g_nprogs = 0;
	for (unsigned t = 0; t < sizeof SECMAP / sizeof SECMAP[0]; t++) {
		bprog *p = &g_progs[g_nprogs++];
		snprintf(p->sec, sizeof p->sec, "%s", SECMAP[t].sec);
		p->id = (uint32_t)base + t;
		p->fd = FD0 + base + (int)t;
		p->attach = SECMAP[t].attach;
		p->cgroup = SECMAP[t].cgroup;
	}
}

static int put(int base, unsigned t, uint32_t flags)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.attach_bpf_fd = (uint32_t)(FD0 + base) + t;
	a.attach_type = SECMAP[t].attach;
	a.attach_flags = flags;
	return (int)k_attach(&a);
}

/* 1 = netd is up, 0 = a refused attach made it exit */
static int netd_start(unsigned upto)
{
	for (unsigned t = 0; t < upto; t++)
		if (put(NETD, t, 0) < 0)
			return 0;
	return 1;
}

static void reset(void) { memset(slots, 0, sizeof slots); deny_attach = 0; load(OURS); }

int main(void)
{
	/* boot, then two framework restarts in a row */
	reset();
	CHECK(netd_start(NG_CGROUP_PROGS), "netd starts on a clean kernel");
	CHECK(bp_attach_all(CG) == 0 && bp_query_attached() == ALL, "all attached over netd's");
	for (int i = 0; i < 2; i++) {
		CHECK(netd_start(NG_CGROUP_PROGS), "netd restart %d succeeds", i);
		CHECK(bp_query_attached() == 0, "netd restart %d drops ours", i);
		CHECK(bp_ensure_attached(CG) == 1, "restart %d: re-attached", i);
		CHECK(bp_query_attached() == ALL && bp_count_named(CG) == NG_CGROUP_PROGS,
		      "restart %d: the full set, once", i);
	}

	/* nothing to do = nothing touched */
	n_attach = 0;
	CHECK(bp_ensure_attached(CG) == 1 && n_attach == 0, "healthy: %d attach calls", n_attach);

	/* caught in the middle of netd's start: only the missing ones */
	CHECK(netd_start(3), "netd part way");
	n_attach = 0;
	CHECK(bp_ensure_attached(CG) == 1 && n_attach == 3, "3 of 8 missing: %d attach calls", n_attach);

	/* `detach` leaves empty slots; taking them must not lock netd out */
	load(OURS);
	CHECK(bp_detach_named(CG, 0) == NG_CGROUP_PROGS, "detach takes all of ours");
	CHECK(bp_attach_all(CG) == 0 && bp_query_attached() == ALL, "attached to empty slots");
	CHECK(netd_start(NG_CGROUP_PROGS), "netd still starts after detach + serve");
	CHECK(bp_detach_named(CG, 0) == 0, "netd's programs are never detached");
	reset();
	CHECK(bp_ensure_attached(CG) == 1, "ensure fills empty slots");
	CHECK(netd_start(NG_CGROUP_PROGS), "netd still starts after ensure on empty slots");

	/* new daemon after a crash replaces the old set */
	reset();
	load(STALE);
	bp_attach_all(CG);
	load(OURS);
	CHECK(bp_attach_all(CG) == 0 && bp_query_attached() == ALL, "restart: attached");
	bp_detach_named(CG, 1);
	CHECK(bp_count_named(CG) == NG_CGROUP_PROGS && bp_query_attached() == ALL, "restart: no stale set left");

	/* a slot somebody made multi: join it, keep the other program */
	reset();
	for (unsigned t = 0; t < NG_CGROUP_PROGS; t++)
		put(OTHER, t, BPF_F_ALLOW_MULTI);
	CHECK(bp_attach_all(CG) == 0 && bp_query_attached() == ALL, "multi slots: attached");
	CHECK(slots[SECMAP[0].attach].n == 2, "multi slots: the other program stays");
	n_attach = 0;
	CHECK(bp_ensure_attached(CG) == 1 && n_attach == 0, "multi slots: healthy");

	/* the kernel refuses: report it (three of these in a row = PANIC) */
	reset();
	deny_attach = 1;
	CHECK(bp_attach_all(CG) < 0, "refused: attach_all fails");
	CHECK(bp_ensure_attached(CG) == 0, "refused: ensure reports failure");
	deny_attach = 0;
	CHECK(bp_ensure_attached(CG) == 1, "recovers once allowed");

	printf("%d checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
