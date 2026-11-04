/* SPDX-License-Identifier: GPL-2.0 — util.c: strings, files, logging, IPs */
#include "ng.h"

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

static int hexn(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

int str2ip6(const char *s, uint8_t a[16])
{
	int parts[8], np = 0, gap = -1, i = 0;
	const char *p = s;
	if (p[0] == '[') p++;
	memset(a, 0, 16);
	while (*p && np < 8) {
		if (p[0] == ':' && p[1] == ':') {
			if (gap >= 0)
				return -1;
			gap = np;
			p += 2;
			if (!*p)
				break;
			continue;
		}
		if (*p == ':') { p++; continue; }
		int v = 0, digs = 0;
		while (hexn(*p) >= 0 && digs < 4)
			v = v * 16 + hexn(*p++), digs++;
		if (!digs)
			return -1;
		if (*p == '.')
			return -1; /* v4-mapped suffix unsupported */
		parts[np++] = v;
		if (*p == ':')
			p++;
		else if (*p)
			return -1;
	}
	if (gap < 0) {
		if (np != 8)
			return -1;
		for (i = 0; i < 8; i++) {
			a[i * 2] = parts[i] >> 8;
			a[i * 2 + 1] = parts[i] & 0xff;
		}
		return 0;
	}
	/* expand zero run */
	int head = gap, tail = np - gap, filled = 8 - np;
	uint16_t full[8] = {0};
	for (i = 0; i < head; i++)
		full[i] = parts[i];
	for (i = 0; i < tail; i++)
		full[i + head + filled] = parts[head + i];
	for (i = 0; i < 8; i++) {
		a[i * 2] = full[i] >> 8;
		a[i * 2 + 1] = full[i] & 0xff;
	}
	return 0;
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
