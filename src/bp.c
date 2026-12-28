/* SPDX-License-Identifier: GPL-2.0
 * bp.c — BPF syscall wrappers, minimal ELF loader (legacy maps + .text
 * subprograms + RELA fixups), cgroup attach/query, ring buffer consumer.
 *
 * No libbpf/BTF/CO-RE: bpf/netgate.bpf.c is compiled for exactly this loader.
 */
#include "ng.h"
#include <arpa/inet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <linux/bpf.h>

#ifndef __NR_bpf
#define __NR_bpf 321
#endif

long sys_bpf(int cmd, void *attr, size_t size)
{
	return syscall(__NR_bpf, cmd, attr, size);
}

/* ---- ELF ---- */
typedef struct { uint8_t e_ident[16]; uint16_t t, m; uint32_t v;
                 uint64_t e, phoff, shoff; uint32_t flags;
                 uint16_t ehs, phes, phn, shes, shn, shstrn; } E64eh;
typedef struct { uint32_t n, t; uint64_t f; uint64_t a, o; uint64_t sz;
                 uint32_t l, si; uint64_t ea, en; } E64sh;
typedef struct { uint32_t n; uint8_t b, t; uint16_t sh; uint64_t v, sz; } E64sy;
typedef struct { uint64_t o, i; } E64rel; /* Elf64_Rel (REL, 16B) */

#define SYMTYPE(sy)  ((sy).b & 0xf)
#define STT_OBJECT_  1
#define STT_FUNC_    2
#define R_BPF_64_64  1
#define R_BPF_64_32  10
#define SHT_PROGBITS 1
#define SHT_SYMTAB   2
#define SHT_REL      9

#define binx struct bpf_insn

typedef struct {
	char name[32];
	int fd;
} bmap;

typedef struct {
	char sec[64];
	int fd;
	uint32_t id; /* kernel prog id (QUERY reports ids, not fds) */
	enum bpf_attach_type attach;
	int cgroup;  /* attached to the cgroup root (else: pinned only) */
} bprog;

static bmap g_maps[32];
static int g_nmaps;
static bprog g_progs[12];
static int g_nprogs;

static int pin_lookup(const char *map);

static int map_fd(const char *name)
{
	for (int i = 0; i < g_nmaps; i++)
		if (!strcmp(g_maps[i].name, name))
			return g_maps[i].fd;
	return -1;
}

/* resolve a map fd: in-process table first, then the bpffs pin (ctl/
 * mapdump subcommands run without loaded objects). caches pin fds. */
int bp_fd_resolved(const char *name)
{
	int fd = map_fd(name);
	if (fd >= 0)
		return fd;
	fd = pin_lookup(name);
	if (fd >= 0 && g_nmaps < (int)(sizeof g_maps / sizeof g_maps[0])) {
		snprintf(g_maps[g_nmaps].name, sizeof g_maps[g_nmaps].name, "%s",
		         name);
		g_maps[g_nmaps].fd = fd;
		g_nmaps++;
	}
	return fd;
}

int bp_fd(const char *map_name) { return map_fd(map_name); }

/* fd of a loaded program by its ELF section ("cgroup/egress"), -1 if none */
int bp_prog_fd(const char *sec)
{
	for (int i = 0; i < g_nprogs; i++)
		if (!strcmp(g_progs[i].sec, sec))
			return g_progs[i].fd;
	return -1;
}
int bp_ring_fd(void) { return map_fd("events"); }

static int map_create(const char *name, uint32_t type, uint32_t ks, uint32_t vs,
                      uint32_t max, uint32_t mflags)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_type = type;
	a.key_size = ks;
	a.value_size = vs;
	a.max_entries = max;
	a.map_flags = mflags;
	snprintf(a.map_name, sizeof a.map_name, "%.15s", name);
	int fd = sys_bpf(BPF_MAP_CREATE, &a, sizeof a);
	if (fd < 0)
		ng_log("bpf: map %s create failed: %s", name, strerror(errno));
	else
		ng_log("bpf: map %s fd=%d type=%u key=%u val=%u max=%u",
		     name, fd, type, ks, vs, max);
	return fd;
}

/* cgroup programs first: their SECMAP index is the bit in attach_mask
 * (status reports NG_CGROUP_PROGS as progs_expected; all attached =
 * (1 << NG_CGROUP_PROGS) - 1). Socket filters are not attached anywhere;
 * they are pinned and referenced by the DD chain. */
struct secdef { const char *sec; enum bpf_attach_type attach; uint32_t ptype;
                int cgroup; };
static const struct secdef SECMAP[] = {
	{ "cgroup/connect4", BPF_CGROUP_INET4_CONNECT, BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 1 },
	{ "cgroup/connect6", BPF_CGROUP_INET6_CONNECT, BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 1 },
	{ "cgroup/sendmsg4", BPF_CGROUP_UDP4_SENDMSG,  BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 1 },
	{ "cgroup/sendmsg6", BPF_CGROUP_UDP6_SENDMSG,  BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 1 },
	{ "cgroup/egress",   BPF_CGROUP_INET_EGRESS,   BPF_PROG_TYPE_CGROUP_SKB, 1 },
	{ "cgroup/recvmsg4", BPF_CGROUP_UDP4_RECVMSG,  BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 1 },
	{ "cgroup/recvmsg6", BPF_CGROUP_UDP6_RECVMSG,  BPF_PROG_TYPE_CGROUP_SOCK_ADDR, 1 },
	{ "cgroup/ingress",  BPF_CGROUP_INET_INGRESS,  BPF_PROG_TYPE_CGROUP_SKB, 1 },
	{ "socket/ng_xt4",   0,                        BPF_PROG_TYPE_SOCKET_FILTER, 0 },
	{ "socket/ng_xt6",   0,                        BPF_PROG_TYPE_SOCKET_FILTER, 0 },
};
#define N_CGROUP_PROGS NG_CGROUP_PROGS

static int prog_load_one(binx *insns, size_t cnt, const char *license,
                         uint32_t prog_type, uint32_t expected_attach)
{
	union bpf_attr a;
	char *log = calloc(1, 131072);
	memset(&a, 0, sizeof a);
	a.prog_type = prog_type;
	a.insn_cnt = (uint32_t)cnt;
	a.insns = (uint64_t)(uintptr_t)insns;
	a.license = (uint64_t)(uintptr_t)license;
	a.log_level = 1;
	a.log_size = 131072;
	a.log_buf = (uint64_t)(uintptr_t)log;
	snprintf(a.prog_name, sizeof a.prog_name, "netgate");
	a.expected_attach_type = expected_attach;
	int fd = sys_bpf(BPF_PROG_LOAD, &a, sizeof a);
	if (fd < 0) {
		ng_log("bpf: prog load failed (type=%u): %s", prog_type,
		     strerror(errno));
		if (log[0]) {
			char keep[40000];
			snprintf(keep, sizeof keep, "%s", log);
			ng_log("verifier:\n%s", keep);
		}
	}
	free(log);
	return fd;
}

int bp_load_object(const char *path)
{
	char *buf;
	size_t len;
	if (read_file(path, &buf, &len) < 0) {
		ng_log("bpf: cannot read %s", path);
		return -1;
	}
	E64eh *eh = (E64eh *)buf;
	if (len < sizeof *eh || memcmp(eh->e_ident, "\x7f" "ELF", 4) || buf[4] != 2) {
		ng_log("bpf: %s not ELF64", path);
		free(buf);
		return -1;
	}
	E64sh *shs = (E64sh *)(buf + eh->shoff);
	E64sh *secnames = &shs[eh->shstrn];
	const char *symnames = NULL;
	E64sh *text_sec = NULL, *maps_sec = NULL;
	E64sy *syms = NULL;
	int nsyms = 0;

	for (int i = 0; i < (int)eh->shn; i++) {
		E64sh *sh = &shs[i];
		const char *nm = secnames->o + buf + sh->n;
		if (sh->t == SHT_SYMTAB) {
			syms = (E64sy *)(buf + sh->o);
			nsyms = sh->sz / sizeof(E64sy);
			symnames = buf + shs[sh->l].o;
		} else if (sh->t == SHT_PROGBITS) {
			if (!strcmp(nm, ".text"))
				text_sec = sh;
			else if (!strcmp(nm, "maps"))
				maps_sec = sh;
		}
	}
	if (!maps_sec || !syms) {
		ng_log("bpf: no maps section/symtab in %s", path);
		free(buf);
		return -1;
	}

	/* maps */
	for (int s = 0; s < nsyms; s++) {
		E64sy *sy = &syms[s];
		if (SYMTYPE(*sy) != STT_OBJECT_)
			continue;
		if (sy->sh != (uint16_t)(maps_sec - shs))
			continue;
		const char *nm = symnames + sy->n;
		uint8_t *def = (uint8_t *)buf + maps_sec->o + sy->v;
		uint32_t type = *(uint32_t *)(def + 0), ks = *(uint32_t *)(def + 4),
		         vs = *(uint32_t *)(def + 8), max = *(uint32_t *)(def + 12);
		int fd;
		if (map_fd(nm) >= 0) {
			ng_log("bpf: map %s reused", nm);
			continue; /* owned by an earlier-loaded object */
		}
		if (g_nmaps >= (int)(sizeof g_maps / sizeof g_maps[0])) {
			ng_log("bpf: too many maps (%s): raise g_maps", nm);
			free(buf);
			return -1;
		}
		uint32_t mflags = *(uint32_t *)(def + 16);
		if (ks == 0 && vs == 0 && max > 0)
			type = BPF_MAP_TYPE_RINGBUF;
		else if (type != BPF_MAP_TYPE_ARRAY && type != BPF_MAP_TYPE_HASH &&
		         type != BPF_MAP_TYPE_LRU_HASH &&
		         type != BPF_MAP_TYPE_LPM_TRIE &&
		         type != BPF_MAP_TYPE_PERCPU_ARRAY)
			type = BPF_MAP_TYPE_HASH;
		if (type == BPF_MAP_TYPE_LPM_TRIE)
			mflags |= BPF_F_NO_PREALLOC;
		fd = map_create(nm, type, ks, vs, max, mflags);
		if (fd < 0) { free(buf); return -1; }
		snprintf(g_maps[g_nmaps].name, 32, "%s", nm);
		g_maps[g_nmaps].fd = fd;
		g_nmaps++;
	}

	/* programs */
	char lic[8] = "GPL";
	for (int i = 0; i < (int)eh->shn; i++) {
		E64sh *r = &shs[i];
		if (r->t == SHT_PROGBITS &&
		    !strcmp(secnames->o + buf + r->n, "license")) {
			memcpy(lic, buf + r->o, 4);
			lic[4] = 0;
		}
	}
	for (int i = 0; i < (int)eh->shn; i++) {
		E64sh *sh = &shs[i];
		const char *nm = secnames->o + buf + sh->n;
		if (sh->t != SHT_PROGBITS)
			continue;
		const struct secdef *sd = NULL;
		for (unsigned k = 0; k < sizeof SECMAP / sizeof SECMAP[0]; k++)
			if (!strcmp(nm, SECMAP[k].sec)) { sd = &SECMAP[k]; break; }
		if (!sd)
			continue;

		E64sh *rel = NULL;
		for (int j = 0; j < (int)eh->shn; j++) {
			E64sh *r = &shs[j];
			if (r->t != SHT_REL)
				continue;
			char rname[96];
			snprintf(rname, sizeof rname, ".rel%s", nm);
			if (!strcmp(secnames->o + buf + r->n, rname)) {
				rel = r;
				break;
			}
		}
		/* --- subprogram-aware merge with dead-code pruning ---
		 * The verifier rejects unreachable instructions, so we copy only
		 * the .text FUNC ranges transitively referenced (via
		 * R_BPF_64_32 relocs) from the program section, laid out in
		 * offset order before the program body (entry function last). */
		size_t text_full = text_sec ? text_sec->sz : 0;
		size_t progsz = sh->sz;
		size_t cap = text_full + progsz + 8192;
		binx *insns = calloc(1, cap);

		struct fn { const char *name; long off, size; int keep; };
		struct fn fns[16];
		int nfn = 0;
		for (int q = 0; q < nsyms && nfn < 16; q++) {
			E64sy *sy = &syms[q];
			if (SYMTYPE(*sy) != STT_FUNC_ ||
			    (text_sec && sy->sh != (uint16_t)(text_sec - shs)))
				continue;
			fns[nfn].name = symnames + sy->n;
			fns[nfn].off = (long)sy->v;
			fns[nfn].size = (long)sy->sz;
			fns[nfn].keep = 0;
			nfn++;
		}
		for (int a2 = 0; a2 < nfn; a2++)
			for (int b2 = a2 + 1; b2 < nfn; b2++)
				if (fns[b2].off < fns[a2].off) {
					struct fn t2 = fns[a2];
					fns[a2] = fns[b2];
					fns[b2] = t2;
				}

		E64sh *rell[4];
		int n_rell = 0;
		char wantp[96];
		snprintf(wantp, sizeof wantp, ".rel%s", secnames->o + buf + sh->n);
		for (int j = 0; j < (int)eh->shn; j++) {
			E64sh *r2 = &shs[j];
			if (r2->t != SHT_REL)
				continue;
			const char *rn = secnames->o + buf + r2->n;
			if (!strcmp(rn, wantp) || !strcmp(rn, ".rel.text"))
				if (n_rell < 4)
					rell[n_rell++] = r2;
		}

		/* marking closure: a reloc targets byte (raw+1)*8 + st_value in
		 * symbol section sy->sh; mark the function owning that byte.
		 * Repeat until fixed point (transitive calls inside .rel.text). */
		int prog_sec_idx = (int)(sh - shs);
		int text_idx = text_sec ? (int)(text_sec - shs) : -1;
		int progress = 1;
		for (int iter = 0; iter < 8 && progress; iter++) {
			progress = 0;
			for (int li = 0; li < n_rell; li++) {
				E64sh *rx = rell[li];
				int is_text = !strcmp(secnames->o + buf + rx->n, ".rel.text");
				const E64sh *src_sec = is_text ? text_sec : sh;
				if (!src_sec)
					continue;
				E64rel *rs = (E64rel *)(buf + rx->o);
				for (int rr = 0; rr < rx->sz / (int)sizeof(E64rel); rr++) {
					E64rel *re = &rs[rr];
					if ((int)(re->i & 0xffffffffu) != R_BPF_64_32)
						continue;
					E64sy *sy2 = &syms[(int)(re->i >> 32)];
					if ((int)sy2->sh != text_idx)
						continue; /* intra-program or maps: no marking needed */
					int32_t rim = *(int32_t *)((char *)buf + src_sec->o +
					                           re->o + 4);
					long tbyte = ((long)rim + 1) * 8 + sy2->v;
					for (int f = 0; f < nfn; f++)
						if (!fns[f].keep && tbyte >= fns[f].off &&
						    tbyte < fns[f].off + fns[f].size) {
							fns[f].keep = 1;
							progress = 1;
						}
				}
			}
		}

		/* layout */
		size_t off2 = 0;
		size_t prog_base = 0; /* entry must be at insn 0; callees follow */
		memcpy((char *)insns + off2, (char *)buf + sh->o, progsz);
		off2 += progsz;
		long fn_base2[16];
		for (int f = 0; f < nfn; f++) {
			fn_base2[f] = (long)off2;
			if (fns[f].keep) {
				memcpy((char *)insns + off2,
				       (char *)buf + text_sec->o + fns[f].off,
				       (size_t)fns[f].size);
				off2 += (size_t)fns[f].size;
			}
		}
		size_t total = off2;

		/* apply */
		for (int li = 0; li < n_rell; li++) {
			E64sh *rx = rell[li];
			int is_text = !strcmp(secnames->o + buf + rx->n, ".rel.text");
			const E64sh *src_sec = is_text ? text_sec : sh;
			E64rel *rs = (E64rel *)(buf + rx->o);
			for (int rr = 0; rr < rx->sz / (int)sizeof(E64rel); rr++) {
				E64rel *re = &rs[rr];
				int type = (int)(re->i & 0xffffffffu);
				int symi = (int)(re->i >> 32);
				E64sy *sy = &syms[symi];
				size_t site;
				if (is_text) {
					site = SIZE_MAX;
					for (int f = 0; f < nfn; f++)
						if (fns[f].keep &&
						    (long)re->o >= fns[f].off &&
						    (long)re->o < fns[f].off + fns[f].size) {
							site = (size_t)fn_base2[f] +
							       (re->o - (size_t)fns[f].off);
						}
					if (site == SIZE_MAX)
						continue; /* relocated code was dropped */
				} else {
					site = prog_base + re->o;
				}
				binx *t = (binx *)((char *)insns + site);
				if (type == R_BPF_64_64) {
					int fd2 = map_fd(symnames + sy->n);
					if (fd2 < 0) {
						ng_log("bpf: reloc to unknown map %s",
						      symnames + sy->n);
						free(insns); free(buf); return -1;
					}
					t->imm = fd2;
					t->src_reg = 1; /* BPF_PSEUDO_MAP_FD */
					(t + 1)->imm = 0;
					continue;
				}
				if (type != R_BPF_64_32)
					continue;
				long tbyte = -1;
				int tprog = 0;
				int32_t rim = t->imm;
				if ((int)sy->sh == text_idx) {
					tbyte = ((long)rim + 1) * 8 + sy->v;
				} else if ((int)sy->sh == prog_sec_idx) {
					tprog = 1;
					tbyte = ((long)rim + 1) * 8 + sy->v;
				} else {
					ng_log("bpf: unresolved call reloc (sec %u)", sy->sh);
					free(insns); free(buf); return -1;
				}
				long target_insn;
				if (tprog) {
					target_insn = ((long)prog_base + tbyte) / 8;
				} else {
					target_insn = -1;
					for (int f = 0; f < nfn; f++)
						if (fns[f].keep && tbyte >= fns[f].off &&
						    tbyte < fns[f].off + fns[f].size)
							target_insn = (fn_base2[f] +
							               (tbyte - fns[f].off)) / 8;
					if (target_insn < 0) {
						ng_log("bpf: call into dropped function (off %ld)",
						      tbyte);
						free(insns); free(buf); return -1;
					}
				}
				long self = (long)site / 8;
				t->imm = (int)(target_insn - (self + 1));
			}
		}

		if (getenv("NGDBG")) {
			ng_log("DBG %s total=%zu nfn=%d kept=%d", nm, total, nfn,
			       ({ int c = 0; for (int f = 0; f < nfn; f++) c += fns[f].keep; c; }));
		}

		int fd = prog_load_one(insns, total / 8, lic, sd->ptype, sd->attach);
		free(insns);
		if (fd < 0 && !sd->cgroup) {
			/* xt matchers are optional: DD falls back to iptables rows */
			ng_log("bpf: %s unavailable, DD uses the iptables fallback", nm);
			continue;
		}
		if (fd < 0) { free(buf); return -1; }
		if (g_nprogs < 12) {
			snprintf(g_progs[g_nprogs].sec, 64, "%s", nm);
			g_progs[g_nprogs].fd = fd;
			g_progs[g_nprogs].attach = sd->attach;
			g_progs[g_nprogs].cgroup = sd->cgroup;
			{
				struct bpf_prog_info pi;
				memset(&pi, 0, sizeof pi);
				union bpf_attr qi;
				memset(&qi, 0, sizeof qi);
				qi.info.bpf_fd = (uint32_t)fd;
				qi.info.info = (uint64_t)(uintptr_t)&pi;
				qi.info.info_len = sizeof pi;
				if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &qi, sizeof qi) == 0)
					g_progs[g_nprogs].id = pi.id;
			}
			g_nprogs++;
		}
	}
	free(buf);
	ng_log("bpf: loaded %d maps, %d progs", g_nmaps, g_nprogs);
	return g_nprogs > 0 ? 0 : -1;
}

/* Attach one program to the cgroup. Plain (flags 0) goes first: netd attaches
 * its own set that way on every start, and the kernel refuses (EPERM) an
 * attach whose flags differ from those of the programs already in the slot.
 * A slot taken with ALLOW_MULTI, possible while it is empty (after `detach`),
 * would make the next netd exit at start and zygote restart with it, forever.
 * Plain means the last one in replaces the other: a restarted netd drops
 * ours, bp_ensure_attached() puts them back. ALLOW_MULTI is only for a slot
 * somebody else already made multi. */
static int attach_prog(int cg, const bprog *p)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.target_fd = cg;
	a.attach_bpf_fd = p->fd;
	a.attach_type = p->attach;
	if (sys_bpf(BPF_PROG_ATTACH, &a, sizeof a) == 0)
		return 0;
	int e1 = errno;
	a.attach_flags = BPF_F_ALLOW_MULTI;
	if (sys_bpf(BPF_PROG_ATTACH, &a, sizeof a) == 0)
		return 0;
	ng_log("bpf: attach %s: plain=%s MULTI=%s (type=%d fd=%d cgfd=%d)",
	       p->sec, strerror(e1), strerror(errno), p->attach, p->fd, cg);
	return -1;
}

int bp_attach_all(const char *cgroup_path)
{
	int fd = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		ng_log("bpf: open %s: %s", cgroup_path, strerror(errno));
		return -1;
	}
	for (int i = 0; i < g_nprogs; i++) {
		if (!g_progs[i].cgroup)
			continue;
		if (attach_prog(fd, &g_progs[i]) < 0) {
			close(fd);
			return -1;
		}
		ng_log("bpf: attached %s", g_progs[i].sec);
	}
	close(fd);
	return 0;
}

/* Watchdog: put back the programs that are gone (netd replaces them when it
 * starts). Only the missing ones are touched. Returns 1 when all of ours are
 * attached afterwards. */
int bp_ensure_attached(const char *cgroup_path)
{
	const int all = (1 << N_CGROUP_PROGS) - 1;
	int before = bp_query_attached();
	if (before == all)
		return 1;
	int fd = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		ng_log("bpf: open %s: %s", cgroup_path, strerror(errno));
		return 0;
	}
	int put = 0;
	for (int i = 0; i < g_nprogs; i++) {
		if (!g_progs[i].cgroup)
			continue;
		int live = 0;
		for (unsigned t = 0; t < N_CGROUP_PROGS; t++)
			if (SECMAP[t].attach == g_progs[i].attach)
				live = before >= 0 && (before & (1 << t));
		if (!live && attach_prog(fd, &g_progs[i]) == 0)
			put++;
	}
	close(fd);
	int after = bp_query_attached();
	ng_log("bpf: hooks were replaced (mask %d), re-attached %d, mask now %d",
	       before, put, after);
	return after == all;
}

/* Detach every program named "netgate" attached directly to the cgroup.
 * keep_own: spare the programs this process loaded. Used by `serve` after
 * its own attach (in a multi slot a crashed daemon's set stays next to ours
 * and keeps enforcing its stale maps), and by `detach`
 * (a fresh process: everything of ours goes). Programs of netd and others
 * have other names and are never touched. Returns how many went. */
static int walk_named(const char *cgroup_path, int detach, int keep_own);

int bp_detach_named(const char *cgroup_path, int keep_own)
{
	return walk_named(cgroup_path, 1, keep_own);
}

/* programs named "netgate" attached to the cgroup (expect N_CGROUP_PROGS;
 * more means a previous run's set is still live) */
int bp_count_named(const char *cgroup_path)
{
	return walk_named(cgroup_path, 0, 0);
}

static int walk_named(const char *cgroup_path, int detach, int keep_own)
{
	int cg = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cg < 0)
		return -1;
	int n = 0;
	for (unsigned t = 0; t < N_CGROUP_PROGS; t++) {
		uint32_t ids[64];
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.query.target_fd = cg;
		a.query.attach_type = SECMAP[t].attach;
		a.query.prog_ids = (uint64_t)(uintptr_t)ids;
		a.query.prog_cnt = 64;
		if (sys_bpf(BPF_PROG_QUERY, &a, sizeof a) < 0)
			continue;
		for (uint32_t i = 0; i < a.query.prog_cnt && i < 64; i++) {
			int own = 0;
			for (int p = 0; p < g_nprogs; p++)
				own |= g_progs[p].id && g_progs[p].id == ids[i];
			if (own && keep_own)
				continue;
			union bpf_attr g;
			memset(&g, 0, sizeof g);
			g.prog_id = ids[i];
			int pfd = sys_bpf(BPF_PROG_GET_FD_BY_ID, &g, sizeof g);
			if (pfd < 0)
				continue;
			struct bpf_prog_info pi;
			memset(&pi, 0, sizeof pi);
			union bpf_attr qi;
			memset(&qi, 0, sizeof qi);
			qi.info.bpf_fd = (uint32_t)pfd;
			qi.info.info = (uint64_t)(uintptr_t)&pi;
			qi.info.info_len = sizeof pi;
			int ours = sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &qi, sizeof qi) == 0 &&
			           !strcmp(pi.name, "netgate");
			if (ours && !detach) {
				n++;
			} else if (ours) {
				union bpf_attr d;
				memset(&d, 0, sizeof d);
				d.target_fd = cg;
				d.attach_bpf_fd = pfd;
				d.attach_type = SECMAP[t].attach;
				if (sys_bpf(BPF_PROG_DETACH, &d, sizeof d) == 0)
					n++;
				else
					ng_log("bpf: detach id %u: %s", ids[i], strerror(errno));
			}
			close(pfd);
		}
	}
	close(cg);
	return n;
}

/* remove the bpffs pins (maps live on while a program still uses them) */
void bp_unpin_all(const char *dir)
{
	DIR *d = opendir(dir);
	if (!d)
		return;
	struct dirent *e;
	char path[512];
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.')
			continue;
		snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
		unlink(path);
	}
	closedir(d);
	rmdir(dir);
}

int bp_query_attached(void)
{
	int fd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int mask = 0;
	uint32_t ids[16];
	for (unsigned t = 0; t < N_CGROUP_PROGS; t++) {
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.query.target_fd = fd;
		a.query.attach_type = SECMAP[t].attach;
		a.query.query_flags = BPF_F_QUERY_EFFECTIVE;
		a.query.prog_ids = (uint64_t)(uintptr_t)ids;
		a.query.prog_cnt = 16;
		if (sys_bpf(BPF_PROG_QUERY, &a, sizeof a) == 0) {
			uint32_t cnt = a.query.prog_cnt;
			for (uint32_t i = 0; i < cnt && i < 16; i++)
				for (int p = 0; p < g_nprogs; p++)
					if (ids[i] == g_progs[p].id && g_progs[p].id)
						mask |= 1 << t;
		}
	}
	close(fd);
	return mask;
}

void bp_pin_all(const char *dir)
{
	char path[256];
	mkdir(dir, 0700);
	for (int i = 0; i < g_nmaps; i++) {
		snprintf(path, sizeof path, "%s/map_%s", dir, g_maps[i].name);
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.bpf_fd = g_maps[i].fd;
		a.pathname = (uint64_t)(uintptr_t)path;
		unlink(path);
		if (sys_bpf(BPF_OBJ_PIN, &a, sizeof a) < 0)
			ng_log("bpf: pin %s: %s", path, strerror(errno));
	}
	for (int i = 0; i < g_nprogs; i++) {
		snprintf(path, sizeof path, "%s/prog_%s", dir,
		         strrchr(g_progs[i].sec, '/') + 1);
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.bpf_fd = g_progs[i].fd;
		a.pathname = (uint64_t)(uintptr_t)path;
		unlink(path);
		sys_bpf(BPF_OBJ_PIN, &a, sizeof a);
	}
}

/* ---- map CRUD ---- */
/* helper: if a named map is not loaded in THIS process (ctl/mapdump
 * subcommands), resolve it from the bpffs pin; cached after first hit. */
static int pin_lookup(const char *map)
{
	char path[256];
	snprintf(path, sizeof path, "/sys/fs/bpf/netgate/map_%s", map);
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.pathname = (uint64_t)(uintptr_t)path;
	a.file_flags = 0; /* RDONLY view: sufficient for mapdump/ctl reads;
	                   * the daemon's write fds come from map creation.
	                   * (O_RDWR is rejected with EINVAL by OBJ_GET on
	                   * this kernel.) */
	int fd = sys_bpf(7 /* BPF_OBJ_GET */, &a, sizeof a);
	if (fd < 0)
		ng_log("bpf: obj_get pin %s: %s", path, strerror(errno));
	return fd;
}

int bp_update(const char *map, const void *k, const void *v)
{
	int fd = bp_fd_resolved(map);
	if (fd < 0) return -1;
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_fd = fd;
	a.key = (uint64_t)(uintptr_t)k;
	a.value = (uint64_t)(uintptr_t)v;
	a.flags = BPF_ANY;
	return sys_bpf(BPF_MAP_UPDATE_ELEM, &a, sizeof a) == 0 ? 0 : -1;
}

int bp_delete(const char *map, const void *k)
{
	int fd = bp_fd_resolved(map);
	if (fd < 0) return -1;
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_fd = fd;
	a.key = (uint64_t)(uintptr_t)k;
	return sys_bpf(BPF_MAP_DELETE_ELEM, &a, sizeof a) == 0 ? 0 : -1;
}

int bp_get(const char *map, const void *k, void *v)
{
	int fd = bp_fd_resolved(map);
	if (fd < 0) return -1;
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_fd = fd;
	a.key = (uint64_t)(uintptr_t)k;
	a.value = (uint64_t)(uintptr_t)v;
	return sys_bpf(BPF_MAP_LOOKUP_ELEM, &a, sizeof a) == 0 ? 0 : -1;
}

/* Copy out every entry of a hash map with BPF_MAP_LOOKUP_BATCH: a few
 * syscalls for the whole map instead of two per entry (8192 flows: 0.9 ms
 * instead of 8.3 ms on the phone). Returns the entry count, or -1 when the
 * kernel has no batch ops for the map (the caller walks it instead). */
int bp_dump(const char *map, void *keys, void *vals, int max, size_t ks, size_t vs)
{
	int fd = bp_fd_resolved(map);
	if (fd < 0)
		return -1;
	uint32_t in = 0, out = 0; /* hash maps: the token is a bucket index */
	int n = 0, first = 1;
	while (n < max) {
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.batch.map_fd = fd;
		a.batch.in_batch = first ? 0 : (uint64_t)(uintptr_t)&in;
		a.batch.out_batch = (uint64_t)(uintptr_t)&out;
		a.batch.keys = (uint64_t)(uintptr_t)((uint8_t *)keys + (size_t)n * ks);
		a.batch.values = (uint64_t)(uintptr_t)((uint8_t *)vals + (size_t)n * vs);
		a.batch.count = (uint32_t)(max - n);
		long rc = sys_bpf(BPF_MAP_LOOKUP_BATCH, &a, sizeof a);
		if (rc < 0 && errno != ENOENT) {
			if (first && !n)
				return -1; /* no batch support: walk */
			break;             /* ENOSPC: buffer full */
		}
		n += (int)a.batch.count;
		if (rc < 0)
			break;             /* ENOENT: that was the last bucket */
		in = out;
		first = 0;
	}
	return n;
}

/* delete n keys (BPF_MAP_DELETE_BATCH; one by one where that stops at a key
 * already gone, e.g. evicted by the LRU). Returns how many went. */
int bp_delete_many(const char *map, const void *keys, int n, size_t ks)
{
	int fd = bp_fd_resolved(map), done = 0, i = 0;
	if (fd < 0 || n <= 0)
		return 0;
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.batch.map_fd = fd;
	a.batch.keys = (uint64_t)(uintptr_t)keys;
	a.batch.count = (uint32_t)n;
	if (sys_bpf(BPF_MAP_DELETE_BATCH, &a, sizeof a) == 0)
		return n;
	if (errno == ENOENT) { /* stopped at a missing key: skip it */
		done = (int)a.batch.count;
		i = done + 1;
	}
	for (; i < n; i++)
		if (bp_delete(map, (const uint8_t *)keys + (size_t)i * ks) == 0)
			done++;
	return done;
}

int bp_next(const char *map, const void *k, void *nk)
{
	int fd = bp_fd_resolved(map);
	if (fd < 0) return -1;
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_fd = fd;
	a.key = (uint64_t)(uintptr_t)k;
	a.next_key = (uint64_t)(uintptr_t)nk;
	return sys_bpf(BPF_MAP_GET_NEXT_KEY, &a, sizeof a) == 0 ? 0 : -1;
}

/* ---- event queue consumer ----
 * One ring per CPU (emit_event, netgate_common.h): eq_wpos is a per-CPU
 * counter, CPU c writes eq slots [c * NG_EQ_PER_CPU, (c + 1) * NG_EQ_PER_CPU).
 * A slot is taken only when its seq is the position read for it (a slot two
 * programs raced for, or one already overwritten, is skipped). Each drain
 * hands the events of all rings to mon.c in time order. */

static uint64_t eq_rpos[NG_EQ_CPUS];

/* write positions of the rings; returns how many rings there are */
static int eq_wpos_read(uint64_t *w)
{
	static uint64_t *all; /* one value per possible CPU, for the kernel */
	int ncpu = ng_possible_cpus();
	uint32_t z = 0;
	int n = ncpu < NG_EQ_CPUS ? ncpu : NG_EQ_CPUS;
	if (!all)
		all = calloc((size_t)ncpu, sizeof *all);
	if (!all || bp_get("eq_wpos", &z, all) < 0)
		return 0;
	memcpy(w, all, (size_t)n * sizeof *w);
	return n;
}

int bp_ring_start(void)
{
	uint64_t w[NG_EQ_CPUS] = { 0 };
	int n = eq_wpos_read(w);
	for (int c = 0; c < n; c++)
		eq_rpos[c] = w[c]; /* start at tail: no historical flood */
	return 0;
}

static int ev_cmp(const void *a, const void *b)
{
	uint64_t x = ((const struct ng_event *)a)->ts_ns;
	uint64_t y = ((const struct ng_event *)b)->ts_ns;
	return x < y ? -1 : x > y;
}

int bp_drain_events(void)
{
	static struct ng_event batch[NG_EQ_SLOTS];
	uint64_t w[NG_EQ_CPUS] = { 0 };
	int rings = eq_wpos_read(w), n = 0;
	for (int c = 0; c < rings; c++) {
		if (w[c] > eq_rpos[c] + NG_EQ_PER_CPU)
			eq_rpos[c] = w[c] - NG_EQ_PER_CPU; /* lapped: oldest intact slot */
		for (; eq_rpos[c] < w[c]; eq_rpos[c]++) {
			uint32_t slot = (uint32_t)c * NG_EQ_PER_CPU +
			                (uint32_t)(eq_rpos[c] % NG_EQ_PER_CPU);
			struct ng_event *ev = &batch[n];
			if (bp_get("eq", &slot, ev) == 0 && ev->ts_ns &&
			    ev->seq == (uint32_t)eq_rpos[c])
				n++;
		}
	}
	qsort(batch, (size_t)n, sizeof batch[0], ev_cmp);
	for (int i = 0; i < n; i++)
		mon_push(&batch[i]);
	return n;
}

/* 1 when both xt matcher programs are loaded and pinned (DD can use them) */
int bp_xt_ready(void)
{
	int n = 0;
	for (int i = 0; i < g_nprogs; i++)
		if (!strcmp(g_progs[i].sec, "socket/ng_xt4") ||
		    !strcmp(g_progs[i].sec, "socket/ng_xt6"))
			n++;
	return n == 2;
}
