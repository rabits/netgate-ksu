/* SPDX-License-Identifier: GPL-2.0
 * api.c — unix-socket request/response plane for `netgated ctl` / WebUI,
 * plus the loopback HTTP fallback for browsers.
 *
 * Frame: "<token>\n<method>\n<body...>" then EOF (client SHUT_WR)
 *        -> JSON reply, close.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/un.h>
#include <arpa/inet.h>

#define REQ_MAX (4 * 1024 * 1024)   /* rules.import of a big policy */

static int g_listen_fd = -1;
static int g_http_fd = -1;
static char g_token[65];

static void mk_token(void)
{
	char *have = NULL;
	if (read_file(NG_TOKEN, &have, NULL) == 0 && strlen(have) >= 16) {
		snprintf(g_token, sizeof g_token, "%s", have);
		g_token[strcspn(g_token, "\n")] = 0;
		free(have);
		return;
	}
	free(have);
	unsigned char r[24];
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		if (read(fd, r, sizeof r) != (ssize_t)sizeof r)
			ng_log("api: short urandom read");
		close(fd);
	}
	for (unsigned i = 0; i < sizeof r; i++)
		snprintf(g_token + i * 2, 3, "%02x", r[i]);
	write_file_atomic(NG_TOKEN, g_token, strlen(g_token));
	chmod(NG_TOKEN, 0600);
}

int api_start(const char *sockpath)
{
	mk_token();
	unlink(sockpath);
	g_listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (g_listen_fd < 0)
		return -1;
	struct sockaddr_un a;
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	snprintf(a.sun_path, sizeof a.sun_path, "%s", sockpath);
	if (bind(g_listen_fd, (void *)&a, sizeof a) < 0) {
		ng_log("api: bind: %s", strerror(errno));
		return -1;
	}
	chmod(sockpath, 0660);
	listen(g_listen_fd, 16);
	int fl = fcntl(g_listen_fd, F_GETFL, 0);
	fcntl(g_listen_fd, F_SETFL, fl | O_NONBLOCK);
	return 0;
}

int api_start_http(int port)
{
	g_http_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (g_http_fd < 0) {
		ng_log("api: http socket: %s", strerror(errno));
		return -1;
	}
	int on = 1;
	setsockopt(g_http_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	struct sockaddr_in a;
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_port = htons((unsigned short)port);
	a.sin_addr.s_addr = htonl(0x7f000001u);
	if (bind(g_http_fd, (void *)&a, sizeof a) < 0 || listen(g_http_fd, 8) < 0) {
		ng_log("api: http bind: %s", strerror(errno));
		close(g_http_fd);
		g_http_fd = -1;
		return -1;
	}
	ng_log("api: http on 127.0.0.1:%d", port);
	return 0;
}

int api_http_fd(void) { return g_http_fd; }
int api_listen_fd(void) { return g_listen_fd; }

void api_stop(void)
{
	if (g_listen_fd >= 0)
		close(g_listen_fd);
	g_listen_fd = -1;
	if (g_http_fd >= 0)
		close(g_http_fd);
	g_http_fd = -1;
}

static int write_all(int fd, const char *b, size_t n)
{
	size_t off = 0;
	while (off < n) {
		ssize_t w = write(fd, b + off, n - off);
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && errno == EAGAIN) {
			struct pollfd pf = { .fd = fd, .events = POLLOUT };
			if (poll(&pf, 1, 2000) <= 0)
				return -1;
			continue;
		}
		if (w <= 0)
			return -1;
		off += (size_t)w;
	}
	return 0;
}

/* read until EOF (the client shuts down its write side) or timeout */
static char *read_frame(int fd, size_t *out_len, int timeout_ms)
{
	size_t cap = 4096, len = 0;
	char *b = malloc(cap);
	if (!b)
		return NULL;
	for (;;) {
		struct pollfd pf = { .fd = fd, .events = POLLIN };
		if (poll(&pf, 1, timeout_ms) <= 0)
			break;
		if (len + 1 >= cap) {
			if (cap >= REQ_MAX)
				break;
			cap *= 2;
			char *nb = realloc(b, cap);
			if (!nb)
				break;
			b = nb;
		}
		ssize_t r = read(fd, b + len, cap - 1 - len);
		if (r <= 0)
			break;
		len += (size_t)r;
	}
	b[len] = 0;
	*out_len = len;
	return b;
}

void api_accept(void)
{
	int fd = accept4(g_listen_fd, NULL, NULL, SOCK_CLOEXEC);
	if (fd < 0)
		return;
	size_t total = 0;
	char *req = read_frame(fd, &total, 2000);
	if (!req || !total) {
		free(req);
		close(fd);
		return;
	}
	char *tok = req;
	char *meth = memchr(tok, '\n', total);
	if (!meth || !tok[0]) {
		free(req);
		close(fd);
		return;
	}
	*meth++ = 0;
	char *body = memchr(meth, '\n', (size_t)(req + total - meth));
	if (body)
		*body++ = 0;
	else
		body = meth + strlen(meth);
	/* strip the frame's trailing newline */
	size_t bl = strlen(body);
	while (bl && (body[bl - 1] == '\n' || body[bl - 1] == '\r'))
		body[--bl] = 0;
	sbuf out;
	sb_init(&out);
	if (strcmp(tok, g_token))
		sb_puts(&out, "{\"ok\":false,\"error\":\"token\"}");
	else
		api_route(meth, body, bl, &out);
	sb_puts(&out, "\n");
	write_all(fd, out.b, out.len);
	sb_free(&out);
	free(req);
	close(fd);
}

/* ------------------------------------------------------------------ */
/* HTTP plane (browser fallback). The Honor kernel's event_class_tcp  */
/* probe busy-spins on TCP sends issued after netfilter/bpf state work*/
/* in the same process, so: fork per connection, and forward every   */
/* method over our own unix socket. The main loop only ever calls     */
/* accept4 and waitpid.                                               */
/* ------------------------------------------------------------------ */
static pid_t http_kids[16];
static int http_kid_head;

int api_http_drain(void)
{
	for (int i = 0; i < 16; i++) {
		if (http_kids[i] > 0) {
			int st;
			pid_t g = waitpid(http_kids[i], &st, WNOHANG);
			if (g == http_kids[i] || g < 0)
				http_kids[i] = 0;
		}
	}
	return 0;
}

static void http_reply(int fd, int code, const char *ctype, const char *body,
                       size_t blen)
{
	char hdr[320];
	const char *txt = code == 200 ? "OK" : code == 204 ? "No Content" :
	                  code == 400 ? "Bad Request" : code == 403 ? "Forbidden" :
	                  code == 404 ? "Not Found" : "Error";
	int hn = snprintf(hdr, sizeof hdr,
	                  "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
	                  "Connection: close\r\nAccess-Control-Allow-Origin: *\r\n"
	                  "Access-Control-Allow-Headers: Content-Type, X-NetGate-Token\r\n"
	                  "\r\n", code, txt, ctype ? ctype : "text/plain", blen);
	if (write_all(fd, hdr, (size_t)hn) < 0)
		return;
	if (body && blen)
		write_all(fd, body, blen);
}

static int http_proxy(const char *mname, const char *body, sbuf *out)
{
	int ufd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (ufd < 0)
		return -1;
	struct sockaddr_un ua;
	memset(&ua, 0, sizeof ua);
	ua.sun_family = AF_UNIX;
	snprintf(ua.sun_path, sizeof ua.sun_path, "%s", NG_SOCK);
	if (connect(ufd, (void *)&ua, sizeof ua) < 0) {
		close(ufd);
		return -1;
	}
	sbuf req;
	sb_init(&req);
	sb_printf(&req, "%s\n%s\n", g_token, mname);
	sb_puts(&req, body);
	sb_puts(&req, "\n");
	int w = write_all(ufd, req.b, req.len);
	sb_free(&req);
	if (w < 0) {
		close(ufd);
		return -1;
	}
	shutdown(ufd, SHUT_WR);
	size_t n = 0;
	char *rb = read_frame(ufd, &n, 10000);
	close(ufd);
	if (!rb || !n) {
		free(rb);
		return -1;
	}
	while (n && rb[n - 1] == '\n')
		rb[--n] = 0;
	sb_puts(out, rb);
	free(rb);
	return 0;
}

static void http_serve_conn(int fd)
{
	alarm(25); /* self-kill on any kernel stall; parent unaffected */
	int fl = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
	struct timeval tv = { .tv_sec = 0, .tv_usec = 400000 };
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	size_t cap = 65536, total = 0;
	char *req = malloc(cap);
	char *hdr_end = NULL;
	long clen = -1;
	if (!req)
		return;
	for (;;) {
		struct pollfd pf = { .fd = fd, .events = POLLIN };
		if (poll(&pf, 1, 400) <= 0)
			break;
		if (total + 1 >= cap) {
			if (cap >= REQ_MAX)
				break;
			char *nb = realloc(req, cap * 2);
			if (!nb)
				break;
			req = nb;
			cap *= 2;
			hdr_end = NULL; /* pointers moved: recompute */
			clen = -1;
		}
		ssize_t r = read(fd, req + total, cap - 1 - total);
		if (r <= 0)
			break;
		total += (size_t)r;
		req[total] = 0;
		if (!hdr_end)
			hdr_end = strstr(req, "\r\n\r\n");
		if (hdr_end && clen < 0) {
			char *cl = strcasestr(req, "\nContent-Length:");
			clen = (cl && cl < hdr_end) ? atol(cl + 16) : 0;
		}
		if (hdr_end && clen >= 0 &&
		    total >= (size_t)(hdr_end + 4 - req) + (size_t)clen)
			break;
	}
	req[total] = 0;
	if (!hdr_end)
		hdr_end = strstr(req, "\r\n\r\n");
	if (!total || !hdr_end) {
		free(req);
		return;
	}
	char *body = hdr_end + 4;
	char *sp1 = strchr(req, ' ');
	char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
	if (!sp1 || !sp2 || sp2 > hdr_end) {
		http_reply(fd, 400, "text/plain", "bad", 3);
		free(req);
		return;
	}
	*sp1 = 0;
	*sp2 = 0;
	const char *meth = req;
	char *path = sp1 + 1;
	if (!strcmp(meth, "OPTIONS")) {
		http_reply(fd, 204, "text/plain", NULL, 0);
		free(req);
		return;
	}
	char *q = strchr(path, '?');
	if (q)
		*q++ = 0;
	/* token: ?t= or X-NetGate-Token header */
	char tokbuf[128] = "";
	if (q) {
		char *t = strstr(q, "t=");
		if (t && (t == q || t[-1] == '&')) {
			size_t n = strcspn(t + 2, "&");
			if (n >= sizeof tokbuf)
				n = sizeof tokbuf - 1;
			memcpy(tokbuf, t + 2, n);
		}
	}
	char *th = strcasestr(sp2 + 1, "\nX-NetGate-Token: ");
	if (th && th < hdr_end && !tokbuf[0]) {
		th += 18;
		size_t n = strcspn(th, "\r\n ");
		if (n >= sizeof tokbuf)
			n = sizeof tokbuf - 1;
		memcpy(tokbuf, th, n);
	}
	static const struct { const char *path, *file, *ctype; } statics[] = {
		{ "/", "index.html", "text/html" },
		{ "/index.html", "index.html", "text/html" },
		{ "/app.js", "app.js", "application/javascript" },
		{ "/viz.js", "viz.js", "application/javascript" },
		{ "/style.css", "style.css", "text/css" },
		{ "/icon.svg", "icon.svg", "image/svg+xml" },
		{ "/config.json", "config.json", "application/json" },
	};
	if (!strcmp(meth, "GET")) {
		for (unsigned i = 0; i < sizeof statics / sizeof statics[0]; i++) {
			if (strcmp(path, statics[i].path))
				continue;
			char fp[200];
			snprintf(fp, sizeof fp, NG_MODDIR "/webroot/%s", statics[i].file);
			char *buf = NULL;
			size_t len = 0;
			if (read_file(fp, &buf, &len) < 0)
				http_reply(fd, 404, "text/plain", "missing", 7);
			else
				http_reply(fd, 200, statics[i].ctype, buf, len);
			free(buf);
			free(req);
			return;
		}
	}
	if (strncmp(path, "/api/", 5)) {
		http_reply(fd, 404, "text/plain", "nope", 4);
		free(req);
		return;
	}
	if (strcmp(tokbuf, g_token)) {
		http_reply(fd, 403, "application/json", "{\"error\":\"token\"}", 17);
		free(req);
		return;
	}
	char mname[64];
	snprintf(mname, sizeof mname, "%s", path + 5);
	sbuf out;
	sb_init(&out);
	if (http_proxy(mname, body, &out) == 0)
		http_reply(fd, 200, "application/json", out.b, out.len);
	else
		http_reply(fd, 502, "application/json", "{\"error\":\"proxy\"}", 17);
	sb_free(&out);
	free(req);
}

void api_http_accept(void)
{
	int fd = accept4(g_http_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (fd < 0)
		return;
	pid_t kid = fork();
	if (kid == 0) {
		sigset_t all;
		sigemptyset(&all);
		sigprocmask(SIG_SETMASK, &all, NULL);
		http_serve_conn(fd);
		close(fd);
		_exit(0);
	}
	if (kid > 0) {
		if (http_kids[http_kid_head % 16] > 0)
			waitpid(http_kids[http_kid_head % 16], NULL, WNOHANG);
		http_kids[http_kid_head % 16] = kid;
		http_kid_head++;
	}
	close(fd); /* parent never touches the TCP fd again */
}

/* client side: print the reply as it streams in (no size limit) */
int ctl_run(const char *sockpath, const char *method, const char *body)
{
	char *t = NULL;
	if (read_file(NG_TOKEN, &t, NULL) < 0) {
		fprintf(stderr, "netgated ctl: no token (daemon not started?)\n");
		return 1;
	}
	t[strcspn(t, "\n")] = 0;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		free(t);
		return 1;
	}
	struct sockaddr_un a;
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	snprintf(a.sun_path, sizeof a.sun_path, "%s", sockpath);
	if (connect(fd, (void *)&a, sizeof a) < 0) {
		fprintf(stderr, "netgated ctl: connect: %s\n", strerror(errno));
		free(t);
		close(fd);
		return 1;
	}
	struct timeval tv = { .tv_sec = 30 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	sbuf req;
	sb_init(&req);
	sb_printf(&req, "%s\n%s\n", t, method);
	sb_puts(&req, body ? body : "");
	sb_puts(&req, "\n");
	free(t);
	int w = write_all(fd, req.b, req.len);
	sb_free(&req);
	if (w < 0) {
		close(fd);
		return 1;
	}
	shutdown(fd, SHUT_WR);
	char buf[16384];
	size_t total = 0;
	char last = 0;
	for (;;) {
		ssize_t r = read(fd, buf, sizeof buf);
		if (r <= 0)
			break;
		fwrite(buf, 1, (size_t)r, stdout);
		total += (size_t)r;
		last = buf[r - 1];
	}
	close(fd);
	if (!total) {
		fprintf(stderr, "netgated ctl: no reply\n");
		return 1;
	}
	if (last != '\n')
		putchar('\n');
	return 0;
}
