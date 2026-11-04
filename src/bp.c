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
} bprog;

static bmap g_maps[16];
static int g_nmaps;
static bprog g_progs[8];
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
int bp_ring_fd(void) { return map_fd("events"); }

static int map_create(const char *name, uint32_t type, uint32_t ks, uint32_t vs,
                      uint32_t max)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_type = type;
	a.key_size = ks;
	a.value_size = vs;
	a.max_entries = max;
	snprintf(a.map_name, sizeof a.map_name, "%.15s", name);
	int fd = sys_bpf(BPF_MAP_CREATE, &a, sizeof a);
	if (fd < 0)
		ng_log("bpf: map %s create failed: %s", name, strerror(errno));
	else
		ng_log("bpf: map %s fd=%d type=%u key=%u val=%u max=%u",
		     name, fd, type, ks, vs, max);
	return fd;
}

struct secdef { const char *sec; enum bpf_attach_type attach; uint32_t ptype; };
static const struct secdef SECMAP[] = {
	{ "cgroup/connect4", BPF_CGROUP_INET4_CONNECT, BPF_PROG_TYPE_CGROUP_SOCK_ADDR },
	{ "cgroup/connect6", BPF_CGROUP_INET6_CONNECT, BPF_PROG_TYPE_CGROUP_SOCK_ADDR },
	{ "cgroup/sendmsg4", BPF_CGROUP_UDP4_SENDMSG,  BPF_PROG_TYPE_CGROUP_SOCK_ADDR },
	{ "cgroup/sendmsg6", BPF_CGROUP_UDP6_SENDMSG,  BPF_PROG_TYPE_CGROUP_SOCK_ADDR },
	{ "cgroup/egress",   BPF_CGROUP_INET_EGRESS,   BPF_PROG_TYPE_CGROUP_SKB },
};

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
		if (ks == 0 && vs == 0 && max > 0)
			fd = map_create(nm, BPF_MAP_TYPE_RINGBUF, 0, 0, max);
		else
			fd = map_create(nm, type == BPF_MAP_TYPE_ARRAY ? BPF_MAP_TYPE_ARRAY : BPF_MAP_TYPE_HASH, ks, vs, max);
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
		if (fd < 0) { free(buf); return -1; }
		if (g_nprogs < 8) {
			snprintf(g_progs[g_nprogs].sec, 64, "%s", nm);
			g_progs[g_nprogs].fd = fd;
			g_progs[g_nprogs].attach = sd->attach;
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

int bp_attach_all(const char *cgroup_path)
{
	int fd = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		ng_log("bpf: open %s: %s", cgroup_path, strerror(errno));
		return -1;
	}
	for (int i = 0; i < g_nprogs; i++) {
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.target_fd = fd;
		a.attach_bpf_fd = g_progs[i].fd;
		a.attach_type = g_progs[i].attach;
		a.attach_flags = BPF_F_ALLOW_MULTI;
		if (sys_bpf(BPF_PROG_ATTACH, &a, sizeof a) < 0) {
			int e1 = errno;
			a.attach_flags = 0;
			if (sys_bpf(BPF_PROG_ATTACH, &a, sizeof a) < 0) {
				ng_log("bpf: attach %s: MULTI=%s plain=%s (type=%d fd=%d cgfd=%d)",
				       g_progs[i].sec, strerror(e1), strerror(errno),
				       g_progs[i].attach, g_progs[i].fd, fd);
				close(fd);
				return -1;
			}
		}
		ng_log("bpf: attached %s", g_progs[i].sec);
	}
	close(fd);
	return 0;
}

void bp_detach_all(const char *cgroup_path)
{
	int fd = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return;
	for (int i = 0; i < g_nprogs; i++) {
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.target_fd = fd;
		a.attach_bpf_fd = g_progs[i].fd;
		a.attach_type = g_progs[i].attach;
		sys_bpf(BPF_PROG_DETACH, &a, sizeof a);
	}
	close(fd);
}

int bp_query_attached(void)
{
	int fd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int mask = 0;
	uint32_t ids[16];
	for (unsigned t = 0; t < sizeof SECMAP / sizeof SECMAP[0]; t++) {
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

int bp_verify_attach(void)
{
	return bp_query_attached() == (int)((1u << (sizeof SECMAP / sizeof SECMAP[0])) - 1);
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

void bp_set_flags(void)
{
	struct ng_flags f;
	uint32_t z = 0;
	memset(&f, 0, sizeof f);
	f.mode = g_pol.mode_enforce ? NG_MODE_ENFORCE : NG_MODE_MONITOR;
	f.daemon_uid = getuid();
	f.default_allow = g_pol.app_default == ACT_ALLOW;
	int rc = bp_update("flags", &z, &f);
	if (rc)
		ng_log("bpf: flags write rc=%d errno=%s", rc, strerror(errno));
}

/* ---- policy map building ---- */
static void add_pol(uint32_t uid, int fam, const void *addr, uint8_t proto,
                    uint16_t port, uint32_t rule_id, int deny, long long expires_ms)
{
	struct ng_verdict v;
	struct timespec ts;
	memset(&v, 0, sizeof v);
	v.action = deny ? NG_ACT_DENY : NG_ACT_ALLOW;
	v.proto = proto;
	v.dport = port;
	v.rule_id = rule_id;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	if (expires_ms)
		v.expires_ns = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec +
		               (uint64_t)(expires_ms - now_ms()) * 1000000LL;
	if (fam == 4) {
		struct ng_key4 k = { .uid = uid };
		memcpy(&k.daddr, addr, 4);
		bp_update("pol4", &k, &v);
	} else {
		struct ng_key6 k = { .uid = uid };
		memcpy(k.daddr, addr, 16);
		bp_update("pol6", &k, &v);
	}
}

/* learned (from DNS gate) allow/deny IP entries */
typedef struct {
	uint32_t uid;
	int fam;
	uint8_t addr[16];
	uint8_t proto;
	uint16_t port;
	long long expires_ms;
	uint32_t rule_id;
	int deny;
} learn_e;
static learn_e learn[4096];
static int n_learn;

void bp_clear_learn(void) { n_learn = 0; }

int bp_add_learn(uint32_t uid, int fam, const void *addr, uint8_t proto,
                 uint16_t port, long long expires_ms, uint32_t rule_id, int deny)
{
	learn_e *e = NULL;
	for (int i = 0; i < n_learn; i++) {
		if (learn[i].uid == uid && learn[i].fam == fam &&
		    !memcmp(learn[i].addr, addr, fam == 4 ? 4 : 16) &&
		    learn[i].proto == proto && learn[i].port == port) {
			e = &learn[i];
			break;
		}
	}
	if (!e) {
		if (n_learn >= (int)(sizeof learn / sizeof learn[0]))
			return -1;
		e = &learn[n_learn++];
		e->uid = uid; e->fam = fam; e->proto = proto; e->port = port;
		memcpy(e->addr, addr, fam == 4 ? 4 : 16);
	}
	e->expires_ms = expires_ms;
	e->rule_id = rule_id;
	e->deny = deny;
	add_pol(uid, fam, addr, proto, port, rule_id, deny, expires_ms);
	return 0;
}

static void wipe_map(const char *name, uint8_t *k)
{
	while (bp_next(name, NULL, k) == 0)
		bp_delete(name, k);
}

void pol_apply_bpf(void)
{
	uint8_t k[28];
	wipe_map("pol4", k);
	wipe_map("pol6", k);
	wipe_map("uid_action", k);
	n_learn = 0;

	bp_set_flags();
	/* Infrastructure: the gate's own upstream DNS servers are always
	 * reachable — no user rule needed (resolve path stays open even
	 * under default-deny; IPs come from policy.json upstream_dns). */
	for (int i2 = 0; i2 < NG_MAX_UPSTREAM; i2++) {
		const char *u = g_pol.upstream[i2];
		if (!u[0]) continue;
		char ipb[64]; snprintf(ipb, sizeof ipb, "%s", u);
		char *cl = strchr(ipb, ':'); if (cl) *cl = 0;
		struct in_addr a4; struct in6_addr a6;
		if (inet_pton(AF_INET, ipb, &a4) == 1)
			add_pol(0xfffffffeU, 4, &a4, 0, 0, 0, 0, 0);
		else if (inet_pton(AF_INET6, ipb, &a6) == 1)
			add_pol(0xfffffffeU, 6, &a6, 0, 0, 0, 0, 0);
	}

	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!a->enabled || a->def == ACT_ASK)
			continue;
		uint32_t uid = a->uid_base;
		if (uid == 0xffffffffu)
			uid = pol_uid_of(a->pkg);
		if (uid == 0xffffffffu)
			continue;
		struct ng_uid_act ua;
		memset(&ua, 0, sizeof ua);
		ua.action = a->def == ACT_ALLOW ? NG_ACT_ALLOW : NG_ACT_DENY;
		bp_update("uid_action", &uid, &ua);
	}

	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		if (!r->enabled)
			continue;
		if (r->prefix && r->prefix != (r->fam == 4 ? 32 : 128))
			continue; /* CIDR expansion: v1.x */
		uint32_t uid = r->uid;
		if (uid == 0xffffffffu && r->pkg[0])
			uid = pol_uid_of(r->pkg);
		if (uid == 0xffffffffu)
			uid = 0xfffffffeU; /* NG_UID_ANY wildcard rows */
		add_pol(uid, r->fam, r->fam == 4 ? (void *)&r->ip4 : (void *)r->ip6,
		        r->proto, r->port, r->rule_id, r->action == ACT_DENY,
		        r->expires_ms);
	}
}

/* expire learned entries against the userspace mirror */
void pol_sweep_learn(void)
{
	long long now = now_ms();
	for (int i = 0; i < n_learn; i++) {
		if (learn[i].expires_ms && learn[i].expires_ms < now) {
			add_pol(learn[i].uid, learn[i].fam, learn[i].addr,
			        learn[i].proto, learn[i].port, learn[i].rule_id,
			        learn[i].deny, now); /* already-past -> stale in kernel */
			uint8_t kk[24];
			if (learn[i].fam == 4) {
				struct ng_key4 k = { .uid = learn[i].uid };
				memcpy(&k.daddr, learn[i].addr, 4);
				memcpy(kk, &k, sizeof k);
				bp_delete("pol4", kk);
			} else {
				struct ng_key6 k = { .uid = learn[i].uid };
				memcpy(k.daddr, learn[i].addr, 16);
				memcpy(kk, &k, sizeof k);
				bp_delete("pol6", kk);
			}
			learn[i] = learn[n_learn - 1];
			n_learn--;
			i--;
		}
	}
}

/* ---- ring buffer consumer ---- */

static uint64_t eq_rpos;

int bp_ring_start(void)
{
	uint64_t w = 0;
	uint32_t z = 0;
	if (bp_get("eq_wpos", &z, &w) == 0)
		eq_rpos = w; /* start at tail: no historical flood */
	return 0;
}

int bp_drain_events(void)
{
	uint64_t w = 0;
	uint32_t z = 0;
	int n = 0;
	if (bp_get("eq_wpos", &z, &w) < 0)
		return 0;
	if (eq_rpos == 0 && w > NG_EQ_SLOTS)
		eq_rpos = w - NG_EQ_SLOTS; /* resync after wrap */
	while (eq_rpos < w) {
		struct ng_event ev;
		uint32_t slot = (uint32_t)(eq_rpos % NG_EQ_SLOTS);
		int rc = bp_get("eq", &slot, &ev);
		if (rc == 0 && ev.ts_ns)
			mon_push(&ev);
		eq_rpos++;
		if (++n >= NG_EQ_SLOTS)
			break;
	}
	return n;
}

/* ---- rule hit accounting: fold in-map counters into userspace policy ----
 * Verdicts in map_pol4/pol6 carry {rule_id, hits}; the hooks bump hits on
 * every match. We snapshot per-rule totals and feed the delta to
 * pol_note_hits(), so once_rules expire and the Rules tab shows truth. */
struct bp_hitrow { uint32_t id, tot; };
static struct bp_hitrow hit_prev[512];
int bp_hits_snapshot(struct bp_hitrow *out, int max);
int bp_hits_snapshot(struct bp_hitrow *out, int max)
{
	int n = 0;
	for (int i = 0; i < 512 && n < max; i++)
		if (hit_prev[i].id && hit_prev[i].tot)
			out[n++] = hit_prev[i];
	return n;
}

void bp_harvest_hits(void)
{
	uint32_t acc[512];
	uint32_t acc_id[512];
	int acc_n = 0;
	uint8_t key[32], nkey[32];
	const int ks[2] = { 8, 20 };
	for (int mi = 0; mi < 2; mi++) {
		const char *map = mi ? "pol6" : "pol4";
		int ksx = ks[mi];
		int have = bp_next(map, NULL, nkey) == 0; /* first key */
		int it = 0;
		while (have && it++ < 20000) {
			uint8_t val[40];
			if (bp_get(map, nkey, val) == 0) {
				uint32_t rid, hits;
				memcpy(&rid, val + 4, 4);   /* ng_verdict.rule_id */
				memcpy(&hits, val + 12, 4); /* ng_verdict.hits    */
				if (rid) {
					int q;
					for (q = 0; q < acc_n; q++)
						if (acc_id[q] == rid) { acc[q] += hits; break; }
					if (q == acc_n && acc_n < 512) {
						acc_id[acc_n] = rid;
						acc[acc_n++] = hits;
					}
				}
			}
			memcpy(key, nkey, (size_t)ksx);
			have = bp_next(map, key, nkey);
		}
	}
	for (int q = 0; q < acc_n; q++) {
		int k;
		for (k = 0; k < 512; k++)
			if (hit_prev[k].id == acc_id[q])
				break;
		uint32_t delta = 0;
		if (k < 512) {
			delta = acc[q] >= hit_prev[k].tot ? acc[q] - hit_prev[k].tot : acc[q];
			hit_prev[k].tot = acc[q];
		} else {
			for (k = 0; k < 512; k++)
				if (!hit_prev[k].id || hit_prev[k].tot > acc[q])
					break;
			hit_prev[k].id = acc_id[q];
			hit_prev[k].tot = acc[q];
			delta = acc[q]; /* adopt counters predating our first sight */
		}
		if (delta)
			pol_note_hits(acc_id[q], delta);
	}
}
