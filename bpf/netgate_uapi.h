/* SPDX-License-Identifier: GPL-2.0 */
/*
 * netgate-ksu shared ABI between the BPF objects (bpf/netgate*.bpf.c) and the
 * netgated daemon. Keep in sync; both BPF objects include
 * netgate_maps.h, which derives every map size from the structs below.
 */
#ifndef _NETGATE_UAPI_H
#define _NETGATE_UAPI_H

#include <linux/types.h>
#include <stdint.h>

#define NG_MAGIC      0x4E000000u /* top byte 'N': our packet mark    */
#define NG_MARK(uid)  (NG_MAGIC | ((uid) & 0x00FFFFFFu))
#define NG_IS_MARK(m) (((m) & 0xFF000000u) == 0x4E000000u)
#define NG_UID_OF_MARK(m) ((m) & 0x00FFFFFFu)

#define NG_GATE4      0x0100007fu /* 127.0.0.1 in network byte order  */
#define NG_GATE_PORT  53u         /* gate listens on loopback :53     */

#define NG_FIRST_APP_UID 10000u   /* default_allow applies to apps only */

enum ng_mode { NG_MODE_MONITOR = 0, NG_MODE_ENFORCE = 1 };

enum ng_action {
	NG_ACT_ALLOW = 1,   /* policy allows this flow                      */
	NG_ACT_DENY  = 2,   /* explicit deny                                */
	NG_ACT_REDIR = 3,   /* DNS redirected to gate                       */
	NG_ACT_KILL  = 4,   /* uid_action only: app has no network at all,  */
	                    /* checked before any per-destination verdict   */
};

enum ng_evt_reason {
	NG_EV_ALLOW   = 1,  /* allowed by ip policy               */
	NG_EV_DENY    = 2,  /* denied (no rule or explicit deny)  */
	NG_EV_REDIR   = 3,  /* DNS/TLS-DNS redirect to gate       */
	NG_EV_EXEMPT  = 4,  /* gate's own / exempt socket         */
	NG_EV_MONITOR = 5,  /* monitor mode pass-through          */
	NG_EV_DNSQ    = 6,  /* userspace only: gate saw a query   */
};

/* ng_event.sub for NG_EV_DNSQ: what the gate did with the query */
enum ng_dns_verdict {
	NG_DNS_LEARN  = 1,  /* answered + IPs opened by an allow rule   */
	NG_DNS_OPEN   = 2,  /* answered, nothing opened (dns_open)      */
	NG_DNS_REFUSE = 3,  /* REFUSED (deny rule / kill / closed DNS)  */
	NG_DNS_ASK    = 4,  /* held for a prompt                        */
	NG_DNS_APP    = 5,  /* answered, app has full access            */
};

struct ng_flags {
	__u32 mode;         /* enum ng_mode                       */
	__u32 daemon_uid;   /* socket-cookie-exempt uids also see */
	__u32 default_allow;/* 1 = allow-by-default for app uids  */
	__u32 sys_allow;    /* 1 = privileged uids (<10000) without
	                     *     a rule are allowed ("system" mode) */
	__u32 acct;         /* 1 = count bytes per flow (the network
	                     *     map is recording); counting only,
	                     *     verdicts never read it            */
};

struct ng_key4 {
	__u32 uid;
	__u32 daddr;        /* network order                      */
};

struct ng_key6 {
	__u32 uid;
	__u32 pad;
	__u8  daddr[16];    /* network order                      */
};

/* CIDR ip rules live in LPM tries. The uid is part of the matched bits
 * (always all 32 of them, an exact uid match), so prefixlen is 32 + the
 * address prefix; address bits past the prefix are zero. */
struct ng_lpm4 {
	__u32 prefixlen;
	__u32 uid;
	__u8  daddr[4];     /* network order                      */
};

struct ng_lpm6 {
	__u32 prefixlen;
	__u32 uid;
	__u8  daddr[16];    /* network order                      */
};

/* 16 bytes. expires_ns MUST stay 64-bit: it is compared against
 * bpf_ktime_get_ns() (CLOCK_MONOTONIC), which exceeds u32 four seconds
 * after boot (NETGATE_KSU_FINDINGS.md #3). Per-rule hit counters live in
 * the separate `rhits` map so policy rebuilds never lose them. */
struct ng_verdict {
	__u8  action;       /* enum ng_action                     */
	__u8  proto;        /* 0 = any, 6, 17                     */
	__u16 dport;        /* host order, 0 = any                */
	__u32 rule_id;      /* correlating event -> policy.json   */
	__u64 expires_ns;   /* CLOCK_MONOTONIC deadline, 0 = never */
};

struct ng_uid_act {
	__u8  action;       /* NG_ACT_ALLOW / NG_ACT_DENY / NG_ACT_KILL */
	__u8  pad[3];
	__u32 rule_id;
};

struct ng_stats {
	__u64 allowed;
	__u64 denied;
	__u64 redirected;
	__u64 udp_datagrams;
};

struct ng_recent_key {
	__u32 uid;
	__u32 daddr;        /* v4 address, or xor-fold of the v6 one */
	__u16 dport;
	__u8  proto;
	__u8  fam;
};

struct ng_event {
	__u64 ts_ns;
	__u32 pid;          /* tgid (0 = egress, no task context) */
	__u32 uid;
	__u32 seq;          /* position in its CPU's event ring   */
	__u8  reason;       /* enum ng_evt_reason                 */
	__u8  fam;          /* 4 | 6                              */
	__u8  proto;        /* 6 | 17                             */
	__u8  sub;          /* reason-specific (enum ng_dns_verdict) */
	__u32 daddr4;       /* v4 (network order)                 */
	__u8  daddr6[16];   /* v6                                 */
	__u16 dport;        /* host order                         */
	__u32 rule_id;
	char  comm[16];
};

/* dns_port value. `mark` sits where the padding was: the value keeps its
 * size, so either side may be older than the other (an old object leaves
 * it 0, which the gate reads as "no network known"). */
struct ng_port_owner {
	uint32_t uid;
	uint32_t mark;    /* the socket's fwmark; netd puts the netId it resolves
	                   * for in the low 16 bits (0: unmarked socket) */
	uint64_t ts_ns;
};

/* dnsnat value: the DNS server an app addressed before the hook moved the
 * socket to the gate. Raw bpf_sock_addr words (see netgate.bpf.c). */
struct ng_dnsnat {
	uint32_t ip6[4];  /* fam 6 (also v4-mapped) */
	uint32_t ip4;     /* fam 4                  */
	uint32_t port;    /* raw user_port          */
	uint32_t fam;     /* 4 or 6                 */
};

/* Traffic accounting for the Monitor's network map: one `flows` entry per
 * socket and remote endpoint (an unconnected UDP socket talking to three
 * servers has three). Egress counts what left, ingress what arrived,
 * egress re-validation the packets it dropped, connect/sendmsg the
 * attempts it refused. netgated reads the map every second and turns the
 * counters into per-second deltas; it deletes entries idle for a while,
 * the LRU covers the rest. Loopback traffic is not counted (DNS to the
 * gate is shown from the gate's own log). */
#define NG_FLOW_MAX 8192

struct ng_flow_key {
	__u64 cookie;       /* socket cookie                       */
	__u8  raddr[16];    /* remote address; v4 in the first 4   */
	__u16 rport;        /* remote port, host order             */
	__u8  proto;        /* 6 | 17 | other                      */
	__u8  fam;          /* 4 | 6                               */
	__u32 pad;
};

enum ng_flow_verdict {
	NG_FV_NONE  = 0,    /* only received so far                */
	NG_FV_ALLOW = 1,    /* the policy allowed it               */
	NG_FV_DENY  = 2,    /* the policy refused / dropped it     */
	NG_FV_PASS  = 3,    /* monitor mode: not checked           */
	NG_FV_SYS   = 4,    /* privileged uid without a rule: the
	                     * DD chain decided (and let it out)   */
};

struct ng_flow {
	__u64 tx_bytes;     /* IP bytes sent                       */
	__u64 rx_bytes;     /* IP bytes received                   */
	__u64 first_ns;     /* CLOCK_MONOTONIC                     */
	__u64 last_ns;
	__u32 tx_pkts;
	__u32 rx_pkts;
	__u32 drops;        /* packets egress re-validation dropped */
	__u32 refused;      /* connect()/sendmsg() refused (EPERM) */
	__u32 uid;
	__u32 rule_id;      /* rule behind the latest verdict      */
	__u16 lport;        /* local port, host order (0 unknown)  */
	__u8  verdict;      /* enum ng_flow_verdict, the latest    */
	__u8  pad;
	__u32 pad2;
};

/* flow_acct() kinds */
#define NG_FL_TX      0
#define NG_FL_RX      1
#define NG_FL_DROP    2
#define NG_FL_REFUSED 3

#define NG_UID_ANY 0xfffffffeU  /* wildcard-uid policy rows */

/* Event queue: one ring of NG_EQ_PER_CPU slots per CPU (see emit_event in
 * netgate_common.h). CPU c owns eq slots [c * NG_EQ_PER_CPU, (c + 1) *
 * NG_EQ_PER_CPU); events of CPUs past NG_EQ_CPUS are not recorded. */
#define NG_EQ_CPUS    16
#define NG_EQ_PER_CPU 256
#define NG_EQ_SLOTS   (NG_EQ_CPUS * NG_EQ_PER_CPU)
#define NG_EQ_RECSZ   128   /* room for ng_event + slack */

/* map names used by loader/daemon */
#define NG_MAP_FLAGS    "flags"
#define NG_MAP_POL4     "pol4"
#define NG_MAP_POL6     "pol6"
#define NG_MAP_UIDACT   "uid_action"
#define NG_MAP_CIDR4    "cidr4"
#define NG_MAP_CIDR6    "cidr6"
#define NG_MAP_EXEMPT   "exempt"
#define NG_MAP_RECENT   "recent"
#define NG_MAP_STATS    "stats"
#define NG_MAP_RHITS    "rhits"
#define NG_MAP_EVT      "events"

/* pinned socket-filter programs referenced by the DD chain (xt_bpf) */
#define NG_XT4_PIN "/sys/fs/bpf/netgate/prog_ng_xt4"
#define NG_XT6_PIN "/sys/fs/bpf/netgate/prog_ng_xt6"

#endif /* _NETGATE_UAPI_H */
