/* SPDX-License-Identifier: GPL-2.0
 * api.c — unix-socket request/response plane for netgatectl / WebUI.
 * Frame: "<token>\n<method>\n<body...>" -> JSON reply, close.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>

static int g_listen_fd = -1;
static int g_http_fd = -1;
static char g_token[65];

static void mk_token(void)
{
	char *have = NULL;
	if (read_file(NG_TOKEN, &have, NULL) == 0 && strlen(have) >= 16) {
		snprintf(g_token, sizeof g_token, "%s", have);
		char *nl = strchr(g_token, '\n');
		if (nl)
			*nl = 0;
		free(have);
		return;
	}
	unsigned char r[24];
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd >= 0) {
		ssize_t got = read(fd, r, sizeof r);
		(void)got;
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
	g_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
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
	listen(g_listen_fd, 8);
	int fl = fcntl(g_listen_fd, F_GETFL, 0);
	fcntl(g_listen_fd, F_SETFL, fl | O_NONBLOCK);
	return 0;
}

int api_start_http(int port)
{
	g_http_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
	                 0); /* AF_INET not declared in includes; open-coded */
	if (g_http_fd < 0)
		return -1;
	int on = 1;
	setsockopt(g_http_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	struct sockaddr_in a;
	memset(&a, 0, sizeof a);
	a.sin_family = 2 /*AF_INET*/;
	a.sin_port = htons((unsigned short)port);
	a.sin_addr.s_addr = htonl(0x7f000001u);
	if (bind(g_http_fd, (void *)&a, sizeof a) < 0 ||
	    listen(g_http_fd, 8) < 0) {
		ng_log("api: http bind: %s", strerror(errno));
		close(g_http_fd);
		g_http_fd = -1;
		return -1;
	}
	return 0;
}

int api_http_fd(void) { return g_http_fd; }

void api_stop(void)
{
	if (g_listen_fd >= 0)
		close(g_listen_fd);
	g_listen_fd = -1;
	if (g_http_fd >= 0)
		close(g_http_fd);
	g_http_fd = -1;
}

int api_listen_fd(void) { return g_listen_fd; }

void api_accept(void)
{
	int fd = accept4(g_listen_fd, NULL, NULL, SOCK_CLOEXEC);
	if (fd < 0)
		return;
	/* read with a short deadline; requests are tiny */
	struct timeval tv = { .tv_sec = 2 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	char req[16384];
	ssize_t total = 0, r;
	for (;;) {
		r = read(fd, req + total, sizeof req - 1 - (size_t)total);
		if (r <= 0)
			break;
		total += r;
		if ((size_t)total + 1 >= sizeof req)
			break;
		/* heuristic single-read for our line protocol */
		memmove(req + total, "", 1);
		if (memchr(req, 0, (size_t)total) == NULL && total < 200)
			; /* keep reading tiny */
	}
	req[total] = 0;

	sbuf out;
	sb_init(&out);
	if (total <= 0) {
		sb_puts(&out, "{\"error\":\"empty\"}");
	} else {
		char *tok = req;
		char *meth = strchr(req, '\n');
		if (!meth) {
			sb_puts(&out, "{\"error\":\"frame\"}");
		} else {
			*meth++ = 0;
			char *body = strchr(meth, '\n');
			if (body)
				*body++ = 0;
			else
				body = meth + strlen(meth);
			if (strcmp(tok, g_token))
				sb_puts(&out, "{\"error\":\"token\"}");
			else
				api_route(meth, body, strlen(body), &out);
		}
	}
	ssize_t off = 0;
	while (off < (ssize_t)out.len) {
		r = write(fd, out.b + off, (size_t)(out.len - off));
		if (r <= 0)
			break;
		off += r;
	}
	sb_free(&out);
	close(fd);
}

/* client side (netgatectl) */
int ctl_run(const char *sockpath, const char *method, const char *body)
{
	char tok[128];
	char *t = NULL;
	if (read_file(NG_TOKEN, &t, NULL) < 0) {
		fprintf(stderr, "netgatectl: no token (daemon not started?)\n");
		return 1;
	}
	snprintf(tok, sizeof tok, "%s", t);
	char *nl = strchr(tok, '\n');
	if (nl)
		*nl = 0;
	free(t);

	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;
	struct sockaddr_un a;
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	snprintf(a.sun_path, sizeof a.sun_path, "%s", sockpath);
	if (connect(fd, (void *)&a, sizeof a) < 0) {
		perror("connect");
		close(fd);
		return 1;
	}
	char hdr[256];
	int hn = snprintf(hdr, sizeof hdr, "%s\n%s\n", tok, method);
	write(fd, hdr, (size_t)hn);
	if (body && *body)
		write(fd, body, strlen(body));
	shutdown(fd, SHUT_WR);
	char buf[65536];
	ssize_t n, total = 0;
	while ((n = read(fd, buf + total, sizeof buf - 1 - (size_t)total)) > 0)
		total += n;
	buf[total] = 0;
	fputs(buf, stdout);
	fputc('\n', stdout);
	close(fd);
	return 0;
}


/* --- HTTP plane (loopback only) for the KernelSU WebUI -----------------
 * GET/POST /api/<method>[?t=TOKEN]  [json body]  -> application/json
 * OPTIONS preflight answered with permissive CORS. Connection: close.
 */
#include <netinet/in.h>
#include <arpa/inet.h>

static void http_reply(int fd, int code, const char *ctype, const char *body,
                       size_t blen)
{
	char hdr[512];
	const char *status = code == 200 ? "OK" :
	                     code == 204 ? "No Content" :
	                     code == 401 ? "Unauthorized" : "Bad Request";
	int n = snprintf(hdr, sizeof hdr,
	               "HTTP/1.0 %d %s\r\n"
	               "Content-Type: %s\r\n"
	               "Content-Length: %zu\r\n"
	               "Access-Control-Allow-Origin: *\r\n"
	               "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
	               "Access-Control-Allow-Headers: X-Netgate-Token\r\n"
	               "Cache-Control: no-store\r\n"
	               "Connection: close\r\n\r\n",
	               code, status, ctype, blen);
	ssize_t off = 0;
	while (n > 0 && off < n) {
		ssize_t w = write(fd, hdr + off, (size_t)(n - off));
		if (w <= 0) break;
		off += w;
	}
	off = 0;
	while (body && (size_t)off < blen) {
		ssize_t w = write(fd, body + off, blen - (size_t)off);
		if (w <= 0) break;
		off += w;
	}
}

void api_http_accept(void)
{
	int fd = accept4(g_http_fd, NULL, NULL, SOCK_CLOEXEC);
	if (fd < 0)
		return;
	struct timeval tv = { .tv_sec = 2 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	static char req[32768];
	ssize_t total = 0, r;
	char *hdr_end = NULL;
	long clen = -1;
	/* read headers, then exactly clen body bytes */
	while (total < (ssize_t)sizeof req - 1) {
		r = read(fd, req + total, sizeof req - 1 - (size_t)total);
		if (r <= 0)
			break;
		total += r;
		req[total] = 0;
		if (!hdr_end)
			hdr_end = strstr(req, "\r\n\r\n");
		if (hdr_end && clen < 0) {
			char *cl = NULL;
			for (char *h = req; (h = strcasestr(h, "\nContent-Length:")) && h < hdr_end; )
				cl = h;
			if (cl)
				clen = atol(cl + 16);
			else
				clen = 0;
		}
		if (hdr_end && clen >= 0 &&
		    total >= (ssize_t)(hdr_end + 4 - req) + clen)
			break;
	}
	if (total <= 0) { close(fd); return; }
	char *body = (hdr_end && clen > 0) ? hdr_end + 4 : req + total;

	char *sp1 = strchr(req, ' ');
	char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
	if (!sp1 || !sp2) { http_reply(fd, 400, "text/plain", "bad", 3); close(fd); return; }
	*sp1 = 0; *sp2 = 0;
	const char *meth = req;
	char *path = sp1 + 1;

	if (!strcmp(meth, "OPTIONS")) {
		http_reply(fd, 204, "text/plain", NULL, 0);
		close(fd);
		return;
	}
	char *q = strchr(path, '?');
	char tokbuf[128] = { 0 };
	if (q) {
		*q++ = 0;
		char *t = q;
		if (!strncmp(t, "t=", 2)) {
			char *amp = strchr(t, '&');
			if (amp) *amp = 0;
			snprintf(tokbuf, sizeof tokbuf, "%s", t + 2);
		}
	}
	if (!tokbuf[0]) {
		char *h = NULL;
		for (char *x = req; (x = strcasestr(x, "\nX-Netgate-Token:")) && x < hdr_end; )
			h = x + 1;
		if (h) {
			h += 16;
			while (*h == ' ') h++;
			char *e = strstr(h, "\r\n");
			size_t l = e ? (size_t)(e - h) : strlen(h);
			if (l >= sizeof tokbuf) l = sizeof tokbuf - 1;
			memcpy(tokbuf, h, l);
		}
	}

char mname[64];
	snprintf(mname, sizeof mname, "%s", path + 5);
	char *amp = strchr(mname, '?');
	if (amp) *amp = 0;

	sbuf out;
	sb_init(&out);
	api_route(mname, body, strlen(body), &out);
	http_reply(fd, 200, "application/json", out.b ? out.b : "{}",
	           out.len ? out.len : 2);
	sb_free(&out);
	close(fd);
}
