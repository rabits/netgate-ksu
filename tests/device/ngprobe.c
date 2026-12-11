/* ngprobe — on-device network probe for the NetGate device tests.
 *
 * Runs as root (su), drops to the requested uid (keeping the inet group
 * so Android's paranoid-network check lets it open sockets) and reports
 * what happened in one machine-readable line, which tells the layers apart:
 *
 *   EPERM          the cgroup connect/sendmsg hook refused (policy deny)
 *   TIMEOUT        packets left the socket but nothing came back
 *                  (DD chain / cgroup egress drop, or a silent peer)
 *   REFUSED        the peer answered with RST (reached it)
 *   OK <text>      connected (and, if a request was given, the reply)
 *
 * usage:
 * -i <iface> binds tcp/udp sockets to an interface (when the test network
 * is not the default one).
 *
 *   ngprobe [-u uid] [-t ms] [-i if] tcp  <ip> <port> [request]
 *   ngprobe [-u uid] [-t ms] hold tcp|udp <ip> <port> <request> <wait_file>
 *        connect, then wait until <wait_file> exists, then send the request:
 *        tests that an established flow is cut when its rule goes away.
 *        udp: one exchange first (conntrack ESTABLISHED, so the DD chain
 *        accepts the flow), and send() on a connected socket skips the
 *        sendmsg hook: after the go-file only the egress re-check can stop
 *        it (a dropped datagram surfaces as EPERM from send)
 *   ngprobe [-u uid] [-t ms] udp  <ip> <port> <payload>
 *   ngprobe [-u uid] [-t ms] dns  <name> [server]      A query, any server:53
 *                                                      goes to the gate anyway
 *   ngprobe [-u uid] [-t ms] dnsc <name> [server]      the same the way Android's
 *        DnsResolver does it: connect(), send(), recvfrom(). The resolver drops
 *        a reply whose source is not the server it asked (res_ourserver_p), so
 *        a reply from the gate's own address is reported as BADSRC
 * Escapes \r \n \xNN are decoded in request/payload. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define AID_INET 3003

static int g_timeout = 3000;
static int g_uid = -1;
static const char *g_iface;

static void drop_privs(void)
{
	if (g_uid < 0 || getuid() == (uid_t)g_uid)
		return;
	gid_t g = AID_INET;
	if (setgroups(1, &g) || setresgid(g_uid, g_uid, g_uid) ||
	    setresuid(g_uid, g_uid, g_uid)) {
		printf("ERR setuid %s\n", strerror(errno));
		exit(2);
	}
}

/* socket owned by the test uid: created as root (so it may be bound to an
 * interface), then chowned (sets sk_uid: what egress and xt owner see),
 * then privileges drop (current uid: what the connect hook sees) */
static int mksock(int type, int bind_iface)
{
	int fd = socket(AF_INET, type, 0);
	if (fd < 0) {
		printf("ERR socket %s\n", strerror(errno));
		exit(1);
	}
	if (bind_iface && g_iface &&
	    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, g_iface, strlen(g_iface))) {
		printf("ERR bind %s %s\n", g_iface, strerror(errno));
		exit(1);
	}
	if (g_uid >= 0 && fchown(fd, g_uid, g_uid)) {
		printf("ERR fchown %s\n", strerror(errno));
		exit(1);
	}
	drop_privs();
	return fd;
}

static long long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static size_t unescape(const char *s, char *out, size_t on)
{
	size_t n = 0;
	while (*s && n + 1 < on) {
		if (s[0] == '\\' && s[1] == 'r') { out[n++] = '\r'; s += 2; }
		else if (s[0] == '\\' && s[1] == 'n') { out[n++] = '\n'; s += 2; }
		else if (s[0] == '\\' && s[1] == 'x' && s[2] && s[3]) {
			char h[3] = { s[2], s[3], 0 };
			out[n++] = (char)strtol(h, NULL, 16);
			s += 4;
		} else
			out[n++] = *s++;
	}
	out[n] = 0;
	return n;
}

static void print_reply(const char *tag, const char *b, ssize_t n)
{
	printf("%s ", tag);
	for (ssize_t i = 0; i < n && i < 120; i++)
		putchar(b[i] >= 32 && b[i] < 127 ? b[i] : '.');
	putchar('\n');
}

static int fail(const char *what)
{
	if (errno == EPERM || errno == EACCES)
		printf("EPERM %s\n", what);
	else if (errno == ECONNREFUSED || errno == ECONNRESET)
		printf("REFUSED %s\n", what);
	else if (errno == ETIMEDOUT || errno == EAGAIN || errno == EINPROGRESS)
		printf("TIMEOUT %s\n", what);
	else
		printf("ERR %s %s\n", what, strerror(errno));
	return 1;
}

static int wait_fd(int fd, short ev, int ms)
{
	struct pollfd p = { .fd = fd, .events = ev };
	int r = poll(&p, 1, ms);
	return r > 0 ? p.revents : r;
}

static int tcp_connect(const char *ip, int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
		printf("ERR bad ip\n");
		exit(2);
	}
	int fd = mksock(SOCK_STREAM, 1);
	fcntl(fd, F_SETFL, O_NONBLOCK);
	if (connect(fd, (void *)&a, sizeof a) == 0)
		return fd;
	if (errno != EINPROGRESS) {
		fail("connect");
		exit(1);
	}
	if (wait_fd(fd, POLLOUT, g_timeout) <= 0) {
		errno = ETIMEDOUT;
		fail("connect");
		exit(1);
	}
	int err = 0;
	socklen_t el = sizeof err;
	getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
	if (err) {
		errno = err;
		fail("connect");
		exit(1);
	}
	return fd;
}

static int exchange(int fd, const char *req)
{
	char buf[2048];
	size_t n = unescape(req, buf, sizeof buf);
	if (send(fd, buf, n, MSG_NOSIGNAL) < 0)
		return fail("send");
	if (wait_fd(fd, POLLIN, g_timeout) <= 0) {
		errno = ETIMEDOUT;
		return fail("reply");
	}
	ssize_t r = recv(fd, buf, sizeof buf, 0);
	if (r < 0)
		return fail("recv");
	if (r == 0) {
		printf("CLOSED reply\n");
		return 1;
	}
	print_reply("OK", buf, r);
	return 0;
}

static int cmd_tcp(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	int fd = tcp_connect(argv[0], atoi(argv[1]));
	if (argc < 3) {
		printf("OK connected\n");
		return 0;
	}
	return exchange(fd, argv[2]);
}

static int udp_connect(const char *ip, int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
		printf("ERR bad ip\n");
		exit(2);
	}
	int fd = mksock(SOCK_DGRAM, 1);
	if (connect(fd, (void *)&a, sizeof a) < 0) {
		fail("connect");
		exit(1);
	}
	return fd;
}

static int cmd_hold(int argc, char **argv)
{
	if (argc < 5 || (strcmp(argv[0], "tcp") && strcmp(argv[0], "udp")))
		return 2;
	int udp = !strcmp(argv[0], "udp");
	int fd = udp ? udp_connect(argv[1], atoi(argv[2]))
	             : tcp_connect(argv[1], atoi(argv[2]));
	if (udp) {
		printf("PRIME ");
		if (exchange(fd, argv[3]))
			return 1;
	}
	printf("CONNECTED\n");
	fflush(stdout);
	struct stat st;
	long long until = now_ms() + 60000;
	while (stat(argv[4], &st) != 0) {
		if (now_ms() > until) {
			printf("ERR no go-file\n");
			return 1;
		}
		usleep(100000);
	}
	/* a peer that spoke (or hung up) first would fake the result */
	if (wait_fd(fd, POLLIN, 0) > 0) {
		char b[256];
		ssize_t r = recv(fd, b, sizeof b, MSG_DONTWAIT);
		print_reply(r > 0 ? "EARLY" : "EARLY-CLOSED", b, r > 0 ? r : 0);
		return 1;
	}
	return exchange(fd, argv[3]);
}

static int cmd_udp(int argc, char **argv)
{
	if (argc < 3)
		return 2;
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[1])) };
	inet_pton(AF_INET, argv[0], &a.sin_addr);
	int fd = mksock(SOCK_DGRAM, 1);
	char buf[1500];
	size_t n = unescape(argv[2], buf, sizeof buf);
	if (sendto(fd, buf, n, 0, (void *)&a, sizeof a) < 0)
		return fail("sendto");
	if (wait_fd(fd, POLLIN, g_timeout) <= 0) {
		printf("SENT no-reply\n");
		return 0;
	}
	ssize_t r = recv(fd, buf, sizeof buf, 0);
	if (r < 0)
		return fail("recv");
	print_reply("OK", buf, r);
	return 0;
}

static int cmd_dns(int argc, char **argv, int connected)
{
	if (argc < 1)
		return 2;
	uint8_t q[512], r[1500];
	size_t n = 0;
	uint16_t id = (uint16_t)(now_ms() & 0xffff);
	q[n++] = id >> 8; q[n++] = id & 0xff;
	q[n++] = 0x01; q[n++] = 0x00;            /* RD */
	q[n++] = 0; q[n++] = 1;                  /* QDCOUNT */
	memset(q + n, 0, 6); n += 6;
	for (const char *p = argv[0]; *p;) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		if (l == 0 || l > 63 || n + l + 6 > sizeof q) {
			printf("ERR bad name\n");
			return 2;
		}
		q[n++] = (uint8_t)l;
		memcpy(q + n, p, l);
		n += l;
		p += l + (dot ? 1 : 0);
		if (!dot)
			break;
	}
	q[n++] = 0;
	q[n++] = 0; q[n++] = 1;                  /* A */
	q[n++] = 0; q[n++] = 1;                  /* IN */
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(53) };
	inet_pton(AF_INET, argc > 1 ? argv[1] : "8.8.8.8", &a.sin_addr);
	int fd = mksock(SOCK_DGRAM, 0); /* the hook reroutes it to the gate on lo */
	if (connected) {
		if (connect(fd, (void *)&a, sizeof a) < 0)
			return fail("dns-connect");
		if (send(fd, q, n, 0) < 0)
			return fail("dns-send");
	} else if (sendto(fd, q, n, 0, (void *)&a, sizeof a) < 0)
		return fail("dns-send");
	if (wait_fd(fd, POLLIN, g_timeout) <= 0) {
		errno = ETIMEDOUT;
		return fail("dns-reply");
	}
	struct sockaddr_in from = { 0 };
	socklen_t fl = sizeof from;
	ssize_t got = recvfrom(fd, r, sizeof r, 0, (void *)&from, &fl);
	if (got < 12 || r[0] != q[0] || r[1] != q[1]) {
		printf("ERR bad reply\n");
		return 1;
	}
	char fs[INET_ADDRSTRLEN] = "?";
	inet_ntop(AF_INET, &from.sin_addr, fs, sizeof fs);
	if (connected && (from.sin_addr.s_addr != a.sin_addr.s_addr || from.sin_port != a.sin_port)) {
		char as[INET_ADDRSTRLEN] = "?";
		inet_ntop(AF_INET, &a.sin_addr, as, sizeof as);
		printf("BADSRC reply from %s:%u, asked %s:53 (DnsResolver drops it)\n",
		       fs, ntohs(from.sin_port), as);
		return 1;
	}
	int rcode = r[3] & 0x0f, an = (r[6] << 8) | r[7];
	/* skip the question, print A records */
	size_t off = 12;
	while (off < (size_t)got && r[off])
		off += r[off] + 1;
	off += 5;
	printf("DNS rcode=%d an=%d", rcode, an);
	for (int i = 0; i < an && off + 12 <= (size_t)got; i++) {
		if ((r[off] & 0xc0) == 0xc0)
			off += 2;
		else {
			while (off < (size_t)got && r[off])
				off += r[off] + 1;
			off++;
		}
		uint16_t type = (r[off] << 8) | r[off + 1];
		uint16_t rdl = (r[off + 8] << 8) | r[off + 9];
		off += 10;
		if (type == 1 && rdl == 4 && off + 4 <= (size_t)got)
			printf(" %u.%u.%u.%u", r[off], r[off + 1], r[off + 2], r[off + 3]);
		off += rdl;
	}
	printf(" from=%s:%u\n", fs, ntohs(from.sin_port));
	return rcode ? 1 : 0;
}

int main(int argc, char **argv)
{
	int o;
	while ((o = getopt(argc, argv, "+u:t:i:")) != -1) {
		if (o == 'u')
			g_uid = atoi(optarg);
		else if (o == 'i')
			g_iface = optarg;
		else if (o == 't')
			g_timeout = atoi(optarg);
		else
			return 2;
	}
	if (optind >= argc) {
		fprintf(stderr, "usage: ngprobe [-u uid] [-t ms] [-i iface] tcp|hold|udp|dns|dnsc ...\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	const char *c = argv[optind];
	argc -= optind + 1;
	argv += optind + 1;
	int rc = !strcmp(c, "tcp") ? cmd_tcp(argc, argv)
	       : !strcmp(c, "hold") ? cmd_hold(argc, argv)
	       : !strcmp(c, "udp") ? cmd_udp(argc, argv)
	       : !strcmp(c, "dns") ? cmd_dns(argc, argv, 0)
	       : !strcmp(c, "dnsc") ? cmd_dns(argc, argv, 1) : 2;
	if (rc == 2)
		fprintf(stderr, "bad arguments\n");
	return rc;
}
