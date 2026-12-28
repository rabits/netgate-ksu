/* SPDX-License-Identifier: GPL-2.0 — util.c: strings, files, logging, IPs */
#include "ng.h"

#include <arpa/inet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/xattr.h>

void sb_init(sbuf *s) { s->b = NULL; s->len = s->cap = 0; }
void sb_free(sbuf *s) { free(s->b); s->b = NULL; s->len = s->cap = 0; }

static void sb_need(sbuf *s, size_t n)
{
	if (s->len + n + 1 <= s->cap)
		return;
	size_t cap = s->cap ? s->cap * 2 : 512;
	while (cap < s->len + n + 1)
		cap *= 2;
	char *nb = realloc(s->b, cap);
	if (!nb) { perror("realloc"); exit(1); }
	s->b = nb;
	s->cap = cap;
}

void sb_puts(sbuf *s, const char *str)
{
	size_t n = strlen(str);
	sb_need(s, n);
	memcpy(s->b + s->len, str, n);
	s->len += n;
	s->b[s->len] = 0;
}

void sb_putsz(sbuf *s, const char *str)
{
	if (!str) { sb_puts(s, ""); return; }
	for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
		switch (*p) {
		case '"':  sb_puts(s, "\\\""); break;
		case '\\': sb_puts(s, "\\\\"); break;
		case '\n': sb_puts(s, "\\n"); break;
		case '\r': sb_puts(s, "\\r"); break;
		case '\t': sb_puts(s, "\\t"); break;
		default:
			if (*p < 0x20) {
				char u[8];
				snprintf(u, sizeof u, "\\u%04x", *p);
				sb_puts(s, u);
			} else {
				sb_need(s, 1);
				s->b[s->len++] = *p;
				s->b[s->len] = 0;
			}
		}
	}
}

void sb_printf(sbuf *s, const char *fmt, ...)
{
	char tmp[512];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n < sizeof tmp) {
		sb_puts(s, tmp);
		return;
	}
	char *big = malloc(n + 1);
	va_start(ap, fmt);
	vsnprintf(big, n + 1, fmt, ap);
	va_end(ap);
	sb_puts(s, big);
	free(big);
}

/* log to stderr (redirected to log file by service.sh) unless quiet set */
int ng_quiet = 0;
void ng_log(const char *fmt, ...)
{
	if (ng_quiet)
		return;
	char ts[32];
	time_t t = time(NULL);
	struct tm tmv;
	va_list ap;
	localtime_r(&t, &tmv);
	strftime(ts, sizeof ts, "%m-%d %H:%M:%S", &tmv);
	fprintf(stderr, "[%s] ", ts);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	fflush(stderr);
}

long long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

long long now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* Possible CPUs: a per-CPU map returns one value per possible CPU, so a
 * buffer for a lookup needs this many. The list may be a range or several
 * ("0-7", "0-3,5"): the highest number + 1. Unreadable: 1024, room for any
 * phone (too small would let the kernel write past the buffer). */
int ng_possible_cpus(void)
{
	static int n;
	char *b;
	size_t l;
	if (n)
		return n;
	n = 1024;
	if (read_file("/sys/devices/system/cpu/possible", &b, &l) == 0) {
		long v = -1, max = -1;
		for (size_t i = 0; i <= l; i++) {
			if (i < l && b[i] >= '0' && b[i] <= '9') {
				v = (v < 0 ? 0 : v * 10) + (b[i] - '0');
				continue;
			}
			if (v > max)
				max = v;
			v = -1;
		}
		free(b);
		if (max >= 0 && max < 4096)
			n = (int)max + 1;
	}
	return n;
}

int read_file(const char *path, char **out, size_t *len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct stat st;
	if (fstat(fd, &st) < 0 || st.st_size > 8u << 20) {
		close(fd);
		return -1;
	}
	char *buf = malloc(st.st_size + 1);
	if (!buf) { close(fd); return -1; }
	ssize_t got = 0, r;
	while (got < st.st_size) {
		r = read(fd, buf + got, st.st_size - got);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			break;
		}
		got += r;
	}
	close(fd);
	buf[got] = 0;
	*out = buf;
	if (len)
		*len = got;
	return 0;
}

int write_file_atomic(const char *path, const char *buf, size_t len)
{
	char tmp[512];
	snprintf(tmp, sizeof tmp, "%s.tmp", path);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	size_t off = 0;
	while (off < len) {
		ssize_t w = write(fd, buf + off, len - off);
		if (w <= 0) {
			if (w < 0 && errno == EINTR)
				continue;
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += w;
	}
	if (fsync(fd) < 0) {
		close(fd);
		unlink(tmp);
		return -1;
	}
	close(fd);
	if (rename(tmp, path) < 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* Stop the process named in pidfile if it really is `comm` (pids get reused):
 * SIGTERM, then SIGKILL after timeout_ms. 1 = stopped, 0 = none running,
 * -1 = still there. */
int stop_daemon(const char *pidfile, const char *comm, int timeout_ms)
{
	char *b = NULL, path[64], got[32] = "", want[32];
	size_t n = 0;
	if (read_file(pidfile, &b, &n) < 0)
		return 0;
	long pid = n ? strtol(b, NULL, 10) : 0;
	free(b);
	if (pid <= 1 || pid == getpid())
		return 0;
	snprintf(path, sizeof path, "/proc/%ld/comm", pid);
	snprintf(want, sizeof want, "%.15s\n", comm);
	FILE *f = fopen(path, "re"); /* read_file() goes by st_size: 0 in /proc */
	if (!f)
		return 0;
	int same = fgets(got, sizeof got, f) && !strcmp(got, want);
	fclose(f);
	if (!same)
		return 0;
	if (kill((pid_t)pid, SIGTERM) < 0)
		return errno == ESRCH ? 1 : -1;
	for (int t = 0; t < timeout_ms; t += 50) {
		if (kill((pid_t)pid, 0) < 0 && errno == ESRCH)
			return 1;
		usleep(50 * 1000);
	}
	kill((pid_t)pid, SIGKILL);
	for (int t = 0; t < 1000; t += 50) {
		if (kill((pid_t)pid, 0) < 0 && errno == ESRCH)
			return 1;
		usleep(50 * 1000);
	}
	return -1;
}

const char *ip4str(uint32_t raw_net, char out[16])
{
	const uint8_t *b = (const uint8_t *)&raw_net; /* little host, addr bytes in order */
	snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
	return out;
}

const char *ip6str(const uint8_t a[16], char out[46])
{
	static const char *hex = "0123456789abcdef";
	char *p = out;
	for (int i = 0; i < 16; i += 2) {
		if (i)
			*p++ = ':';
		*p++ = hex[a[i] >> 4];
		*p++ = hex[a[i] & 0xf];
		*p++ = hex[a[i + 1] >> 4];
		*p++ = hex[a[i + 1] & 0xf];
	}
	*p = 0;
	return out;
}

int str2ip4(const char *s, uint32_t *raw_net)
{
	unsigned a, b, c, d;
	if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
		return -1;
	if (a > 255 || b > 255 || c > 255 || d > 255)
		return -1;
	uint8_t bytes[4] = { a, b, c, d };
	memcpy(raw_net, bytes, 4);
	return 0;
}

/* "2001:db8::1", optionally bracketed. inet_pton: the hand-rolled parser
 * lost the "::" gap after a group ("2001:db8::1" -> error). */
int str2ip6(const char *s, uint8_t a[16])
{
	char b[INET6_ADDRSTRLEN + 2];
	size_t n = strlen(s);
	if (n && s[0] == '[') {
		s++;
		n--;
		if (n && s[n - 1] == ']')
			n--;
	}
	if (!n || n >= sizeof b)
		return -1;
	memcpy(b, s, n);
	b[n] = 0;
	return inet_pton(AF_INET6, b, a) == 1 ? 0 : -1;
}

/* run_sh_out: fork/exec /system/bin/sh -c <cmd> with a scrubbed child:
 * unblock all signals, reset SIGPIPE/CHLD to default, close every fd above
 * stdio (popen inherits the daemon's socket/bpf fds; app_process-based CLIs
 * like `settings` intermittently fail binder transactions when spawned from
 * a long-lived service context). */
int run_sh_out(const char *cmd, char *out, size_t on)
{
	out[0] = 0;
	int pfd[2];
	if (pipe(pfd) < 0)
		return -1;
	pid_t pid = fork();
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (pid == 0) {
		sigset_t all;
		sigemptyset(&all);
		sigprocmask(SIG_SETMASK, &all, NULL);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGCHLD, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		dup2(pfd[1], STDOUT_FILENO);
		int dn = open("/dev/null", O_WRONLY);
		if (dn >= 0) {
			dup2(dn, STDERR_FILENO);
			close(dn);
		}
		close(pfd[0]);
		close(pfd[1]);
		int lim = (int)sysconf(_SC_OPEN_MAX);
		if (lim > 4096)
			lim = 4096;
		for (int fd = 3; fd < lim; fd++)
			close(fd);
		execl("/system/bin/sh", "sh", "-c", cmd, (char *)0);
		_exit(127);
	}
	close(pfd[1]);
	size_t got = 0;
	for (;;) {
		ssize_t r = read(pfd[0], out + got, on - 1 - got);
		if (r <= 0)
			break;
		got += (size_t)r;
	}
	out[got] = 0;
	close(pfd[0]);
	int st = 0;
	waitpid(pid, &st, 0);
	char *nl = strchr(out, '\n');
	if (nl)
		*nl = 0;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

#ifndef NG_SH
#define NG_SH "/system/bin/sh" /* the unit tests run on a host */
#endif
/* spawn_sh: the same scrubbed child as run_sh_out, without waiting: the
 * caller drains *out_fd (O_NONBLOCK) from its loop and reaps the pid. */
pid_t spawn_sh(const char *cmd, int *out_fd)
{
	int pfd[2];
	if (pipe(pfd) < 0)
		return -1;
	pid_t pid = fork();
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (pid == 0) {
		sigset_t all;
		sigemptyset(&all);
		sigprocmask(SIG_SETMASK, &all, NULL);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGCHLD, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		dup2(pfd[1], STDOUT_FILENO);
		int dn = open("/dev/null", O_RDWR);
		if (dn >= 0) {
			dup2(dn, STDIN_FILENO);
			dup2(dn, STDERR_FILENO);
			close(dn);
		}
		close(pfd[0]);
		close(pfd[1]);
		int lim = (int)sysconf(_SC_OPEN_MAX);
		if (lim > 4096)
			lim = 4096;
		for (int fd = 3; fd < lim; fd++)
			close(fd);
		execl(NG_SH, "sh", "-c", cmd, (char *)0);
		_exit(127);
	}
	close(pfd[1]);
	fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_NONBLOCK);
	fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
	*out_fd = pfd[0];
	return pid;
}

/* All daemon children take the scrubbed path (clean signal mask, no
 * inherited poisoned binder/socket fds) — see run_sh_out above. */
int run_sh(const char *cmd)
{
	char sink[4];
	return run_sh_out(cmd, sink, sizeof sink);
}

/* Streaming scrubbed exec: line callback for large outputs (pm list). */
int run_sh_stream(const char *cmd, void (*on_line)(char *ln, void *ctx),
                  void *ctx)
{
	int pfd[2];
	if (pipe(pfd) < 0)
		return -1;
	pid_t pid = fork();
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (pid == 0) {
		/* the scrubbed child: clean signal state, no inherited fds */
		sigset_t all;
		sigfillset(&all);
		sigprocmask(SIG_UNBLOCK, &all, NULL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGCHLD, SIG_DFL);
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) {
			dup2(devnull, 2);
			if (devnull > 2)
				close(devnull);
		}
		for (int fd = 3; fd < 1024; fd++)
			if (fd != pfd[1])
				close(fd);
		setenv("PATH", "/product/bin:/system_ext/bin:/system/bin:/vendor/bin", 1);
		setenv("HOME", "/data/local/tmp", 1);
		setenv("ANDROID_ROOT", "/system", 1);
		setenv("TMPDIR", "/data/local/tmp", 1);
		execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	close(pfd[1]);
	char ln[512];
	FILE *f = fdopen(pfd[0], "r");
	if (f) {
		while (fgets(ln, sizeof ln, f))
			on_line(ln, ctx);
		fclose(f);
	} else
		close(pfd[0]);
	int st = 0;
	waitpid(pid, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* ---- ABX radio pin -------------------------------------------------------
 * The REAL settings_global.xml is what a cold boot reads long before the
 * firewall exists. It must say airplane on, WiFi and mobile data off, and
 * keep WiFi/cell out of airplane_mode_toggleable_radios (Honor relights
 * WiFi under airplane mode from that list).
 *
 * Android Binary XML (frameworks/base BinaryXmlSerializer): "ABX\0", then
 * tokens. A token byte is event (low nibble) | data type << 4; payloads are
 * big-endian. Interned strings are a u16 index into a table built in file
 * order; index 0xffff introduces a new u16-length string. SettingsState
 * writes <setting id= name= value= package= ...> with string attributes,
 * e.g. 2f|00 04|00 10|"airplane_mode_on" (ATTRIBUTE|STRING, name index 4,
 * length 16). We walk every token, keep the intern table, and re-emit the
 * document with only the radio values replaced; all other bytes are copied.
 * A document must run from START_DOCUMENT to END_DOCUMENT with balanced
 * tags, so a file caught mid-write is rejected rather than half-propagated.
 */
enum { ABX_START_DOC = 0, ABX_END_DOC = 1, ABX_START_TAG = 2, ABX_END_TAG = 3,
       ABX_ATTRIBUTE = 15 };
enum { ABX_T_NULL = 1, ABX_T_STRING, ABX_T_INTERNED, ABX_T_HEX, ABX_T_B64,
       ABX_T_INT, ABX_T_INT_HEX, ABX_T_LONG, ABX_T_LONG_HEX, ABX_T_FLOAT,
       ABX_T_DOUBLE, ABX_T_TRUE, ABX_T_FALSE };

typedef struct { const unsigned char *p; size_t n; } abx_str;
typedef struct {
	const unsigned char *b;
	size_t n, o;
	abx_str *pool;
	size_t npool, cap;
} abx_rd;
typedef struct {
	size_t tok, vstart, end; /* replaced span: [tok, end); name bytes [tok+1, vstart) */
	char want[96];
} abx_edit;

static int abx_u16(abx_rd *r, unsigned *v)
{
	if (r->o + 2 > r->n)
		return -1;
	*v = (unsigned)r->b[r->o] << 8 | r->b[r->o + 1];
	r->o += 2;
	return 0;
}

static int abx_utf(abx_rd *r, abx_str *s)
{
	unsigned l;
	if (abx_u16(r, &l) < 0 || r->o + l > r->n)
		return -1;
	s->p = r->b + r->o;
	s->n = l;
	r->o += l;
	return 0;
}

/* *fresh = 1 when this occurrence introduced the string into the table */
static int abx_interned(abx_rd *r, abx_str *s, int *fresh)
{
	unsigned i;
	if (fresh)
		*fresh = 0;
	if (abx_u16(r, &i) < 0)
		return -1;
	if (i != 0xffff) {
		if (i >= r->npool)
			return -1;
		*s = r->pool[i];
		return 0;
	}
	if (abx_utf(r, s) < 0)
		return -1;
	if (r->npool == r->cap) {
		size_t nc = r->cap ? r->cap * 2 : 64;
		abx_str *np = realloc(r->pool, nc * sizeof *np);
		if (!np)
			return -1;
		r->pool = np;
		r->cap = nc;
	}
	r->pool[r->npool++] = *s;
	if (fresh)
		*fresh = 1;
	return 0;
}

/* consume a typed payload; string-like payloads come back in *s */
static int abx_value(abx_rd *r, int type, abx_str *s, int *fresh)
{
	s->p = NULL;
	s->n = 0;
	if (fresh)
		*fresh = 0;
	switch (type) {
	case ABX_T_NULL: case ABX_T_TRUE: case ABX_T_FALSE:
		return 0;
	case ABX_T_STRING: case ABX_T_HEX: case ABX_T_B64:
		return abx_utf(r, s);
	case ABX_T_INTERNED:
		return abx_interned(r, s, fresh);
	case ABX_T_INT: case ABX_T_INT_HEX: case ABX_T_FLOAT:
		if (r->o + 4 > r->n)
			return -1;
		r->o += 4;
		return 0;
	case ABX_T_LONG: case ABX_T_LONG_HEX: case ABX_T_DOUBLE:
		if (r->o + 8 > r->n)
			return -1;
		r->o += 8;
		return 0;
	}
	return -1;
}

static int abx_eq(abx_str s, const char *z)
{
	size_t l = strlen(z);
	return s.p && s.n == l && !memcmp(s.p, z, l);
}

/* The pinned value for a radio key; 0 when the key is not ours. */
static int abx_radio_want(abx_str key, abx_str val, char *out, size_t on)
{
	if (abx_eq(key, "airplane_mode_on")) {
		snprintf(out, on, "1");
		return 1;
	}
	if (abx_eq(key, "wifi_on")) {
		snprintf(out, on, "0");
		return 1;
	}
	/* mobile_data and its per-subscription variants mobile_data<subId> */
	if (key.n >= 11 && !memcmp(key.p, "mobile_data", 11)) {
		size_t i = 11;
		while (i < key.n && key.p[i] >= '0' && key.p[i] <= '9')
			i++;
		if (i != key.n)
			return 0;
		snprintf(out, on, "0");
		return 1;
	}
	if (abx_eq(key, "airplane_mode_toggleable_radios")) {
		/* keep every token except the ones that radiate data */
		size_t w = 0;
		out[0] = 0;
		for (size_t i = 0; val.p && i < val.n;) {
			size_t j = i;
			while (j < val.n && val.p[j] != ',')
				j++;
			size_t a = i, b = j;
			while (a < b && val.p[a] == ' ')
				a++;
			while (b > a && val.p[b - 1] == ' ')
				b--;
			char tk[32];
			size_t tl = b - a < sizeof tk - 1 ? b - a : sizeof tk - 1;
			for (size_t k = 0; k < tl; k++) {
				char c = (char)val.p[a + k];
				tk[k] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
			}
			tk[tl] = 0;
			if (tl && strcmp(tk, "wifi") && strcmp(tk, "cell") &&
			    strcmp(tk, "wimax") && w + (b - a) + 2 < on) {
				if (w)
					out[w++] = ',';
				memcpy(out + w, val.p + a, b - a);
				w += b - a;
				out[w] = 0;
			}
			i = j + 1;
		}
		/* empty would read as "unset" on some builds; the boot sanitize
		 * uses the same harmless placeholder */
		if (!w)
			snprintf(out, on, "location");
		return 1;
	}
	return 0;
}

/* Parse a whole document; with pin, collect the edits that pin the radios.
 * Returns the number of edits, -2 malformed/incomplete/unsupported,
 * -3 (pin only) airplane_mode_on absent. */
static int abx_plan(abx_rd *r, int pin, abx_edit **edits)
{
	size_t ned = 0, cap = 0;
	int in_tag = 0, is_setting = 0, have_key = 0, have_val = 0, found_ap = 0;
	int depth = 0, last_ev = -1;
	abx_str key = { 0 }, val = { 0 }, s;
	size_t v_tok = 0, v_start = 0, v_end = 0;
	int v_type = 0, v_fresh = 0;
	*edits = NULL;
	if (r->n < 5 || memcmp(r->b, "ABX\0", 4) || (r->b[4] & 0x0f) != ABX_START_DOC)
		return -2;
	r->o = 4;
	for (;;) {
		int eof = r->o >= r->n;
		int t = eof ? -1 : r->b[r->o];
		if (in_tag && (eof || (t & 0x0f) != ABX_ATTRIBUTE)) {
			/* element head complete: decide on its value */
			char want[96];
			if (pin && is_setting && have_key && have_val &&
			    abx_radio_want(key, val, want, sizeof want)) {
				if (abx_eq(key, "airplane_mode_on"))
					found_ap = 1;
				int str = v_type == ABX_T_STRING || v_type == ABX_T_INTERNED;
				if (!(str && abx_eq(val, want))) {
					/* replacing a value that grew the intern table would
					 * shift every later index */
					if (v_fresh)
						goto bad;
					if (ned == cap) {
						size_t nc = cap ? cap * 2 : 8;
						abx_edit *ne = realloc(*edits, nc * sizeof *ne);
						if (!ne)
							goto bad;
						*edits = ne;
						cap = nc;
					}
					abx_edit *e = &(*edits)[ned++];
					e->tok = v_tok;
					e->vstart = v_start;
					e->end = v_end;
					snprintf(e->want, sizeof e->want, "%s", want);
				}
			}
			in_tag = 0;
		}
		if (eof)
			break;
		if (last_ev == ABX_END_DOC)
			goto bad; /* trailing bytes after the document */
		size_t tok = r->o++;
		int ev = t & 0x0f, ty = t >> 4, fresh;
		last_ev = ev;
		switch (ev) {
		case ABX_START_TAG:
			if (ty != ABX_T_INTERNED || abx_interned(r, &s, NULL) < 0)
				goto bad;
			depth++;
			in_tag = 1;
			is_setting = abx_eq(s, "setting");
			have_key = have_val = 0;
			break;
		case ABX_END_TAG:
			if (ty != ABX_T_INTERNED || abx_interned(r, &s, NULL) < 0 || --depth < 0)
				goto bad;
			break;
		case ABX_ATTRIBUTE: {
			abx_str an, av;
			if (!in_tag || abx_interned(r, &an, NULL) < 0)
				goto bad;
			size_t vs = r->o;
			if (abx_value(r, ty, &av, &fresh) < 0)
				goto bad;
			if (!is_setting)
				break;
			if (abx_eq(an, "name") &&
			    (ty == ABX_T_STRING || ty == ABX_T_INTERNED)) {
				key = av;
				have_key = 1;
			} else if (abx_eq(an, "value")) {
				val = av;
				v_tok = tok;
				v_start = vs;
				v_end = r->o;
				v_type = ty;
				v_fresh = fresh;
				have_val = 1;
			}
			break;
		}
		default: /* document markers, text, comments: typed payload */
			if (abx_value(r, ty, &s, NULL) < 0)
				goto bad;
		}
	}
	if (last_ev != ABX_END_DOC || depth)
		goto bad; /* cut short: a writer was still at it */
	if (pin && !found_ap) {
		free(*edits);
		*edits = NULL;
		return -3;
	}
	return (int)ned;
bad:
	free(*edits);
	*edits = NULL;
	return -2;
}

/* Validate a settings document (flags 0) or pin its radio keys
 * (NG_ABX_PIN). Returns the number of values rewritten; *out receives the
 * new document when that number is > 0 (caller frees), else NULL.
 * -2 malformed/incomplete, -3 (pin) airplane_mode_on absent. */
int ng_abx_pin_buf(const unsigned char *in, size_t n, int flags,
                   unsigned char **out, size_t *outn)
{
	abx_rd r = { in, n, 0, NULL, 0, 0 };
	abx_edit *ed = NULL;
	int ne = abx_plan(&r, flags & NG_ABX_PIN, &ed);
	free(r.pool);
	if (out)
		*out = NULL;
	if (outn)
		*outn = 0;
	if (ne <= 0 || !out) {
		free(ed);
		return ne;
	}
	size_t cap = n + (size_t)ne * (sizeof ed[0].want + 8), w = 0, o = 0;
	unsigned char *b = malloc(cap);
	if (!b) {
		free(ed);
		return -1;
	}
	for (int i = 0; i < ne; i++) {
		size_t nl = strlen(ed[i].want), nb = ed[i].vstart - ed[i].tok - 1;
		memcpy(b + w, in + o, ed[i].tok - o);
		w += ed[i].tok - o;
		b[w++] = (unsigned char)(ABX_ATTRIBUTE | ABX_T_STRING << 4);
		memcpy(b + w, in + ed[i].tok + 1, nb); /* name, verbatim */
		w += nb;
		b[w++] = (unsigned char)(nl >> 8);
		b[w++] = (unsigned char)nl;
		memcpy(b + w, ed[i].want, nl);
		w += nl;
		o = ed[i].end;
	}
	memcpy(b + w, in + o, n - o);
	w += n - o;
	free(ed);
	*out = b;
	*outn = w;
	return ne;
}

/* rewrite a file in place (same inode: works through /proc/<pid>/fd/<n>
 * on a file hidden under a bind mount) */
static int write_in_place(const char *path, const unsigned char *b, size_t w)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	size_t off = 0;
	while (off < w) {
		ssize_t k = pwrite(fd, b + off, w - off, (off_t)off);
		if (k <= 0) {
			if (k < 0 && errno == EINTR)
				continue;
			break;
		}
		off += (size_t)k;
	}
	int rc = off == w && ftruncate(fd, (off_t)w) == 0 && fsync(fd) == 0 ? 0 : -1;
	close(fd);
	return rc;
}

/* Pin (or, with check_only, verify) the radio keys of an ABX settings file
 * in place. Returns the number of values rewritten (checking: that would be
 * rewritten; 0 = pinned), -1 I/O error, -2 not a complete ABX settings
 * document, -3 airplane_mode_on absent. */
int ng_abx_secure_file(const char *path, int check_only)
{
	char *raw = NULL;
	size_t n = 0;
	if (read_file(path, &raw, &n) < 0)
		return -1;
	unsigned char *out = NULL;
	size_t on = 0;
	int ne = ng_abx_pin_buf((unsigned char *)raw, n, NG_ABX_PIN,
	                        check_only ? NULL : &out, &on);
	free(raw);
	if (ne <= 0 || check_only)
		return ne;
	int rc = write_in_place(path, out, on) == 0 ? ne : -1;
	free(out);
	/* trust the disk, not the plan */
	if (rc > 0 && ng_abx_secure_file(path, 1) != 0)
		rc = -1;
	return rc;
}

/* ---- persistent_properties pin ----------------------------------------
 * init's file is protobuf: PersistentProperties { repeated Record
 * properties = 1; } Record { string name = 1; string value = 2; }.
 * persist.radio.airplane_mode_on must read "true" for a cold boot; every
 * other record is copied byte for byte. */
#define NG_PROP_KEY "persist.radio.airplane_mode_on"
#define NG_PROP_VAL "true"

static int pb_varint(const unsigned char *b, size_t n, size_t *o, unsigned long long *v)
{
	*v = 0;
	for (int sh = 0; sh < 64; sh += 7) {
		if (*o >= n)
			return -1;
		unsigned char c = b[(*o)++];
		*v |= (unsigned long long)(c & 0x7f) << sh;
		if (!(c & 0x80))
			return 0;
	}
	return -1;
}

static int pb_skip(const unsigned char *b, size_t n, size_t *o, int wt)
{
	unsigned long long v;
	switch (wt) {
	case 0: return pb_varint(b, n, o, &v);
	case 1: if (*o + 8 > n) return -1; *o += 8; return 0;
	case 5: if (*o + 4 > n) return -1; *o += 4; return 0;
	case 2:
		if (pb_varint(b, n, o, &v) < 0 || v > n - *o)
			return -1;
		*o += (size_t)v;
		return 0;
	}
	return -1; /* groups are not used by init */
}

static size_t pb_put_varint(unsigned char *b, unsigned long long v)
{
	size_t k = 0;
	do {
		b[k++] = (unsigned char)((v & 0x7f) | (v > 0x7f ? 0x80 : 0));
		v >>= 7;
	} while (v);
	return k;
}

/* Returns 0 already pinned (*out NULL), 1 rewritten (*out allocated),
 * -2 malformed. */
int ng_prop_pin_buf(const unsigned char *in, size_t n,
                    unsigned char **out, size_t *outn)
{
	const size_t kl = strlen(NG_PROP_KEY), vl = strlen(NG_PROP_VAL);
	unsigned char rec[128];
	size_t rl = 0;
	rec[rl++] = 0x0a;
	rl += pb_put_varint(rec + rl, kl);
	memcpy(rec + rl, NG_PROP_KEY, kl);
	rl += kl;
	rec[rl++] = 0x12;
	rl += pb_put_varint(rec + rl, vl);
	memcpy(rec + rl, NG_PROP_VAL, vl);
	rl += vl;

	if (out)
		*out = NULL;
	if (outn)
		*outn = 0;
	unsigned char *b = malloc(n + rl + 16);
	if (!b)
		return -1;
	size_t o = 0, w = 0;
	int found = 0, changed = 0;
	while (o < n) {
		size_t t0 = o;
		unsigned long long tag, len;
		if (pb_varint(in, n, &o, &tag) < 0)
			goto bad;
		if (tag != 0x0a) { /* not a property record: keep verbatim */
			if (pb_skip(in, n, &o, (int)(tag & 7)) < 0)
				goto bad;
			memcpy(b + w, in + t0, o - t0);
			w += o - t0;
			continue;
		}
		if (pb_varint(in, n, &o, &len) < 0 || len > n - o)
			goto bad;
		size_t r0 = o, re = o + (size_t)len, q = r0;
		const unsigned char *nm = NULL, *vv = NULL;
		size_t nml = 0, vvl = 0;
		while (q < re) {
			unsigned long long ft, fl;
			if (pb_varint(in, re, &q, &ft) < 0)
				goto bad;
			if ((ft & 7) == 2 && (ft >> 3) <= 2) {
				if (pb_varint(in, re, &q, &fl) < 0 || fl > re - q)
					goto bad;
				if ((ft >> 3) == 1) { nm = in + q; nml = (size_t)fl; }
				else { vv = in + q; vvl = (size_t)fl; }
				q += (size_t)fl;
			} else if (pb_skip(in, re, &q, (int)(ft & 7)) < 0) {
				goto bad;
			}
		}
		o = re;
		if (nm && nml == kl && !memcmp(nm, NG_PROP_KEY, kl)) {
			if (found) { changed = 1; continue; } /* drop duplicates */
			found = 1;
			if (vv && vvl == vl && !memcmp(vv, NG_PROP_VAL, vl)) {
				memcpy(b + w, in + t0, o - t0);
				w += o - t0;
			} else {
				b[w++] = 0x0a;
				w += pb_put_varint(b + w, rl);
				memcpy(b + w, rec, rl);
				w += rl;
				changed = 1;
			}
			continue;
		}
		memcpy(b + w, in + t0, o - t0);
		w += o - t0;
	}
	if (!found) {
		b[w++] = 0x0a;
		w += pb_put_varint(b + w, rl);
		memcpy(b + w, rec, rl);
		w += rl;
		changed = 1;
	}
	if (!changed || !out) {
		free(b);
		return changed;
	}
	*out = b;
	*outn = w;
	return 1;
bad:
	free(b);
	return -2;
}

/* Write dir/name atomically and durably: dir/name.ngtmp<pid>, fsync, rename,
 * fsync dir. The new file takes the directory's SELinux label (what the
 * framework's own files there carry) plus the given owner and mode. */
int ng_write_atomic_at(const char *dir, const char *name, const void *buf,
                       size_t len, int uid, int gid, int mode)
{
	char tmp[256];
	/* per writer: the daemon and a `netgated persist-sync` may overlap */
	if (snprintf(tmp, sizeof tmp, "%s.ngtmp%d", name, (int)getpid()) >= (int)sizeof tmp)
		return -1;
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0)
		return -1;
	int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0) {
		close(dfd);
		return -1;
	}
	char label[256];
	ssize_t ll = fgetxattr(dfd, "security.selinux", label, sizeof label);
	if (ll > 0)
		(void)fsetxattr(fd, "security.selinux", label, (size_t)ll, 0);
	size_t off = 0;
	const char *p = buf;
	while (off < len) {
		ssize_t k = write(fd, p + off, len - off);
		if (k <= 0) {
			if (k < 0 && errno == EINTR)
				continue;
			break;
		}
		off += (size_t)k;
	}
	int ok = off == len;
	if (ok && uid >= 0 && fchown(fd, (uid_t)uid, (gid_t)gid) < 0 && geteuid() == 0)
		ok = 0;
	if (ok && fchmod(fd, (mode_t)mode) < 0)
		ok = 0;
	if (ok && fsync(fd) < 0)
		ok = 0;
	close(fd);
	if (ok && renameat(dfd, tmp, dfd, name) < 0)
		ok = 0;
	if (ok)
		(void)fsync(dfd);
	else
		unlinkat(dfd, tmp, 0);
	close(dfd);
	return ok ? 0 : -1;
}

/* Pin (or verify) persist.radio.airplane_mode_on in a persistent_properties
 * file; the rewrite is atomic (tmp + rename in the same directory). Returns
 * 1 rewritten, 0 already pinned, -1 I/O, -2 malformed. */
int ng_prop_pin_file(const char *path, int check_only)
{
	char *raw = NULL;
	size_t n = 0;
	if (read_file(path, &raw, &n) < 0)
		return -1;
	unsigned char *out = NULL;
	size_t on = 0;
	int r = ng_prop_pin_buf((unsigned char *)raw, n, check_only ? NULL : &out, &on);
	free(raw);
	if (r <= 0 || check_only)
		return r;
	struct stat st;
	char dir[512];
	const char *slash = strrchr(path, '/');
	int rc = -1;
	if (stat(path, &st) == 0 && slash && (size_t)(slash - path) < sizeof dir) {
		memcpy(dir, path, (size_t)(slash - path));
		dir[slash - path] = 0;
		if (!dir[0])
			strcpy(dir, "/");
		rc = ng_write_atomic_at(dir, slash + 1, out, on, (int)st.st_uid,
		                        (int)st.st_gid, (int)(st.st_mode & 07777)) == 0 ? 1 : -1;
	}
	free(out);
	if (rc == 1 && ng_prop_pin_file(path, 1) != 0)
		rc = -1;
	return rc;
}

/* module.conf KEY lookup ("1"/"0"); dflt when file/key missing or malformed */
int conf_flag(const char *key, int dflt)
{
	char *buf;
	size_t len;
	if (read_file("/data/adb/modules/netgate_ksu/config/module.conf",
	              &buf, &len) < 0)
		return dflt;
	int rc = dflt;
	char *line = buf;
	size_t kl = strlen(key);
	while (line && *line) {
		char *nl = strchr(line, '\n');
		if (nl) *nl = 0;
		char *eq = strchr(line, '=');
if (eq && !strncmp(line, key, kl) && line[kl] == '=' &&
		    (kl == 0 || line[kl - 1] != 'x')) {
			if (!strcmp(eq + 1, "1") || !strcmp(eq + 1, "0"))
				rc = eq[1] == '1';
			break;
		}
		line = nl ? nl + 1 : NULL;
	}
	free(buf);
	return rc;
}
