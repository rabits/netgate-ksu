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

#include <poll.h>

#include <sys/stat.h>
#include <sys/wait.h>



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

	g_http_fd = socket(2 /*AF_INET*/, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,

	                 0);

	if (g_http_fd < 0) {

		ng_log("api: http socket: %s", strerror(errno));

		return -1;

	}

	int on = 1;

	setsockopt(g_http_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);

	struct sockaddr_in a;

	memset(&a, 0, sizeof a);

	a.sin_family = 2 /*AF_INET*/;

	a.sin_port = htons((unsigned short)port);

	a.sin_addr.s_addr = htonl(0x7f000001u);

	if (bind(g_http_fd, (void *)&a, sizeof a) < 0 ||

	    listen(g_http_fd, 8) < 0) {

		/* (logged below) */

		ng_log("api: http bind: %s", strerror(errno));

		close(g_http_fd);

		g_http_fd = -1;

		return -1;

	}

	ng_log("api: http on 127.0.0.1:%d", port);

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
	struct timeval tv = { .tv_sec = 2 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	static char req[65536];
	ssize_t total = 0;
	/* Frame: "<token>\n<method>\n<body>\n" — body may itself contain newlines,
	 * so terminate on the SECOND newline after the method line. Methods sent
	 * with no body ("ctl status") terminate on the blank body line. */
	for (;;) {
		struct pollfd pf = { .fd = fd, .events = POLLIN, .revents = 0 };
		if (poll(&pf, 1, 2000) <= 0)
			break;
		ssize_t r = read(fd, req + total, sizeof req - 1 - (size_t)total);
		if (r <= 0)
			break;
		total += r;
		req[total] = 0;
		char *m1 = memchr(req, '\n', (size_t)total);
		if (!m1)
			continue;
		char *m2 = memchr(m1 + 1, '\n', (size_t)(req + total - m1 - 1));
		if (!m2)
			continue;
		if (m2[1] == '\n' || memchr(m2 + 1, '\n', (size_t)(req + total - (m2 + 1))))
			break; /* empty body, or body line terminated */
	}
	if (total <= 0) {
		close(fd);
		return;
	}
	req[total] = 0;
	char *tok = req;
	char *meth = memchr(tok, '\n', (size_t)total);
	if (!meth || !tok[0]) {
		close(fd);
		return;
	}
	*meth++ = 0;
	char *body = memchr(meth, '\n', (size_t)(req + total - meth));
	if (body)
		*body++ = 0;
	else
		body = meth + strlen(meth);
	sbuf out;
	sb_init(&out);
	if (strcmp(tok, g_token))
		sb_puts(&out, "{\"error\":\"token\"}");
	else
		api_route(meth, body, strlen(body), &out);
	sb_puts(&out, "\n");
	ssize_t off = 0;
	while (off < (ssize_t)out.len) {
		ssize_t w = write(fd, out.b + off, (size_t)(out.len - off));
		if (w <= 0)
			break;
		off += w;
	}
	sb_free(&out);
	close(fd);
}

/* ------------------------------------------------------------------ */
/* HTTP plane (browser fallback). The Honor kernel's event_class_tcp  */
/* probe busy-spins on TCP sends issued after netfilter/bpf state work*/
/* in the same process, so: fork per connection, handle reads inline, */
/* forward mutations over our own unix socket. The main loop only ever*/
/* calls accept4 and waitpid.                                         */
/* ------------------------------------------------------------------ */

#include <sys/un.h>

static pid_t http_kids[16];
static int http_kid_head;

int api_http_drain(void) /* reap http children; 1 = a mutator exited */
{
	int changed = 0;
	for (int j2 = 0; j2 < 16; j2++) {
		if (http_kids[j2] > 0) {
			int st;
			pid_t g = waitpid(http_kids[j2], &st, WNOHANG);
			if (g == http_kids[j2] || g < 0)
				http_kids[j2] = 0;
		}
	}
	(void)changed;
	return changed;
}

static void http_reply(int fd, int code, const char *ctype, const char *body,
                       size_t blen)
{
	char hdr[256];
	static char sb2[65536]; /* response bodies (JSON views) fit */
	const char *txt = code == 200 ? "OK" : code == 204 ? "No Content" :
	                  code == 400 ? "Bad Request" : code == 403 ? "Forbidden" :
	                  code == 404 ? "Not Found" : "Error";
	int hn = snprintf(hdr, sizeof hdr,
	                  "HTTP/1.%s %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
	                  "Connection: close\r\nAccess-Control-Allow-Origin: *\r\n"
	                  "Access-Control-Allow-Headers: Content-Type, X-NetGate-Token\r\n"
	                  "\r\n",
	                  body ? "1" : "0", code, txt, ctype ? ctype : "text/plain", blen);
	size_t off = 0;
	while (off < (size_t)hn) {
		ssize_t w = write(fd, hdr + off, (size_t)hn - off);
		if (w <= 0)
			return;
		off += (size_t)w;
	}
	off = 0;
	while (body && off < blen) {
		size_t n = blen - off > sizeof sb2 ? sizeof sb2 : blen - off;
		memcpy(sb2, body + off, n);
		size_t done = 0;
		while (done < n) {
			ssize_t w = write(fd, sb2 + done, n - done);
			if (w <= 0)
				return;
			done += (size_t)w;
		}
		off += n;
	}
}

static int http_proxy_mutation(const char *mname, const char *body, sbuf *out)
{
	int ufd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (ufd < 0)
		return -1;
	struct timeval tv = { .tv_sec = 10 };
	setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	struct sockaddr_un ua;
	memset(&ua, 0, sizeof ua);
	ua.sun_family = AF_UNIX;
	snprintf(ua.sun_path, sizeof ua.sun_path, "%s", NG_SOCK);
	char oneline[8192];
	int bl = (int)strlen(body);
	if (bl > 7000)
		bl = 7000;
	memcpy(oneline, body, (size_t)bl);
	oneline[bl] = 0;
	for (int x = 0; x < bl; x++)
		if (oneline[x] == '\n')
			oneline[x] = ' ';
	char *line = malloc(strlen(g_token) + strlen(mname) + (size_t)bl + 8);
	int ln = sprintf(line, "%s\n%s\n%s\n", g_token, mname, oneline);
	if (connect(ufd, (void *)&ua, sizeof ua) < 0) {
		free(line);
		close(ufd);
		return -1;
	}
	ssize_t w = write(ufd, line, (size_t)ln);
	free(line);
	if (w <= 0) {
		close(ufd);
		return -1;
	}
	shutdown(ufd, SHUT_WR); /* signal end of frame */
	static char rb[65536];
	ssize_t rtotal = 0;
	while (rtotal < (ssize_t)sizeof rb - 1) {
		ssize_t rr = read(ufd, rb + rtotal, sizeof rb - 1 - (size_t)rtotal);
		if (rr <= 0)
			break;
		rtotal += rr;
	}
	close(ufd);
	if (rtotal <= 0)
		return -1;
	rb[rtotal] = 0;
	char *nl = strchr(rb + rtotal - 1, '\n');
	if (nl && nl == rb + rtotal - 1)
		*nl = 0;
	sb_puts(out, rb);
	return 0;
}

static void http_serve_conn(int fd)
{
	alarm(25); /* self-kill on any kernel stall; parent unaffected */
	struct timeval tv = { .tv_sec = 0, .tv_usec = 400000 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	static char req[32768];
	ssize_t total = 0;
	char *hdr_end = NULL;
	long clen = -1;
	while (total < (ssize_t)sizeof req - 1) {
		struct pollfd pf = { .fd = fd, .events = POLLIN, .revents = 0 };
		if (poll(&pf, 1, 400) <= 0)
			break;
		ssize_t r = read(fd, req + total, sizeof req - 1 - (size_t)total);
		if (r <= 0)
			break;
		total += r;
		req[total] = 0;
		if (!hdr_end)
			hdr_end = strstr(req, "\r\n\r\n");
		if (hdr_end && clen < 0) {
			char *cl = strcasestr(req, "\nContent-Length:");
			if (cl && cl >= hdr_end)
				cl = NULL;
			clen = cl ? atol(cl + 16) : 0;
		}
		if (hdr_end && clen >= 0 &&
		    total >= (ssize_t)(hdr_end + 4 - req) + clen)
			break;
	}
	if (total <= 0 || !hdr_end) {
		close(fd);
		return;
	}
	char *body = (hdr_end && clen > 0) ? hdr_end + 4 : req + total;
	char *sp1 = strchr(req, ' ');
	char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
	if (!sp1 || !sp2) {
		http_reply(fd, 400, "text/plain", "bad", 3);
		close(fd);
		return;
	}
	*sp1 = 0;
	*sp2 = 0;
	const char *meth = req;
	char *path = sp1 + 1;
	if (!strcmp(meth, "OPTIONS")) {
		http_reply(fd, 204, "text/plain", NULL, 0);
		close(fd);
		return;
	}
	char *q = strchr(path, '?');
	if (q)
		*q = 0; /* token re-appended from query below */
	if (path[0] != '/') {
		http_reply(fd, 400, "text/plain", "bad", 3);
		close(fd);
		return;
	}
	/* token: ?t= or X-NetGate-Token header */
	char tokbuf[128] = "";
	if (q) {
		char *t = strstr(q + 1, "t=");
		if (t) {
			size_t n = strcspn(t + 2, "&\r ");
			if (n >= sizeof tokbuf)
				n = sizeof tokbuf - 1;
			memcpy(tokbuf, t + 2, n);
		}
	}
	char *th = strcasestr(req, "\nX-NetGate-Token: ");
	if (th && th < hdr_end && !tokbuf[0]) {
		th += 18;
		size_t n = strcspn(th, "\r\n ");
		if (n >= sizeof tokbuf)
			n = sizeof tokbuf - 1;
		memcpy(tokbuf, th, n);
	}
	if (!strcmp(meth, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html") ||
	    !strcmp(path, "/app.js") || !strcmp(path, "/style.css") ||
	    !strcmp(path, "/icon.svg") || !strcmp(path, "/config.json"))) {
		const char *file = NULL, *ctype = "text/plain";
		if (!strcmp(path, "/") || !strcmp(path, "/index.html")) file = "index.html", ctype = "text/html";
		else if (!strcmp(path, "/app.js")) file = "app.js", ctype = "application/javascript";
		else if (!strcmp(path, "/style.css")) file = "style.css", ctype = "text/css";
		else if (!strcmp(path, "/icon.svg")) file = "icon.svg", ctype = "image/svg+xml";
		else if (!strcmp(path, "/config.json")) file = "config.json", ctype = "application/json";
		if (!file) {
			http_reply(fd, 404, "text/plain", "nope", 4);
			close(fd);
			return;
		}
		char fp[160];
		snprintf(fp, sizeof fp, "/data/adb/modules/netgate_ksu/webroot/%s", file);
		char *buf = NULL;
		size_t len = 0;
		if (read_file(fp, &buf, &len) < 0) {
			http_reply(fd, 404, "text/plain", "missing", 7);
			close(fd);
			return;
		}
		http_reply(fd, 200, ctype, buf, len);
		free(buf);
		close(fd);
		return;
	}
	if (strncmp(path, "/api/", 5)) {
		http_reply(fd, 404, "text/plain", "nope", 4);
		close(fd);
		return;
	}
	if (strcmp(tokbuf, g_token)) {
		http_reply(fd, 403, "application/json", "{\"error\":\"token\"}", 18);
		close(fd);
		return;
	}
	char mname[64] = "";
	snprintf(mname, sizeof mname, "%s", path + 5);
	char *amp = strchr(mname, '?');
	if (amp)
		*amp = 0;
	if (q) { /* restore full path form api_route ignores */
	}
	sbuf out;
	sb_init(&out);
	/* Every method goes through the unix socket, where the main loop runs
	 * it with proven semantics; the child never touches bpf maps or
	 * netfilter while holding a TCP connection — the Honor event_class_tcp
	 * probe busy-spins on exactly that combination (observed with in-child
	 * api_route of bodies, and with in-child map updates). */
	int pr = http_proxy_mutation(mname, body, &out);
	if (pr == 0)
		http_reply(fd, 200, "application/json", out.b ? out.b : "{}",
		           out.len ? out.len : 2);
	else
		http_reply(fd, 502, "application/json", "{\"error\":\"proxy\"}", 18);
	sb_free(&out);
	close(fd);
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
		_exit(0);
	}
	if (kid > 0) {
		http_kids[http_kid_head % 16] = kid;
		http_kid_head++;
	}
	close(fd); /* parent never touches the TCP fd again */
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
		return 1;
	}
	struct timeval tv = { .tv_sec = 15 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	if (!body)
		body = "";
	char *req = malloc(strlen(tok) + strlen(method) + strlen(body) + 8);
	int rn = sprintf(req, "%s\n%s\n%s\n", tok, method, body);
	ssize_t w = write(fd, req, (size_t)rn);
	free(req);
	if (w <= 0) {
		close(fd);
		return 1;
	}
	shutdown(fd, SHUT_WR);
	static char rb[65536];
	ssize_t total = 0;
	while (total < (ssize_t)sizeof rb - 1) {
		ssize_t r = read(fd, rb + total, sizeof rb - 1 - (size_t)total);
		if (r <= 0)
			break;
		total += r;
	}
	close(fd);
	if (total <= 0) {
		fprintf(stderr, "netgatectl: no reply\n");
		return 1;
	}
	rb[total] = 0;
	nl = strchr(rb + total - 1, '\n'); /* server frames with trailing \n; body may contain \n */
	if (nl && nl == rb + total - 1)
		*nl = 0;
	fputs(rb, stdout);
	if (!nl) putchar('\n'); else putchar('\n');
	return 0;
}
