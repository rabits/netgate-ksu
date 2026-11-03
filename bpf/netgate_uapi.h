/* SPDX-License-Identifier: GPL-2.0 */
/*
 * netgate-ksu shared ABI between bpf/netgate.bpf.c and netgated daemon.
 * Keep in sync; loader validates sizes against the ELF's map definitions.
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

enum ng_mode { NG_MODE_MONITOR = 0, NG_MODE_ENFORCE = 1 };

enum ng_action {
	NG_ACT_ALLOW = 1,   /* policy allows this flow            */
	NG_ACT_DENY  = 2,   /* explicit deny                      */
	NG_ACT_REDIR = 3,   /* DNS redirected to gate             */
};

enum ng_evt_reason {
	NG_EV_ALLOW   = 1,  /* allowed by ip policy               */
	NG_EV_DENY    = 2,  /* denied (no rule or explicit deny)  */
	NG_EV_REDIR   = 3,  /* DNS/TLS-DNS redirect to gate       */
	NG_EV_EXEMPT  = 4,  /* gate's own / exempt socket         */
	NG_EV_MONITOR = 5,  /* monitor mode pass-through          */
};

struct ng_flags {
	__u32 mode;         /* enum ng_mode                       */
	__u32 daemon_uid;   /* socket-cookie-exempt uids also see */
	__u32 default_allow;/* 1 = allow-by-default (monitor-ish) */
	__u32 pad;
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

struct ng_verdict {
	__u8  action;       /* enum ng_action                     */
	__u8  proto;        /* 0 = any, 6, 17                     */
	__u16 dport;        /* host order, 0 = any                */
	__u32 rule_id;      /* correlating event -> policy.json   */
	__u32 expires_ns;   /* 0 = never                          */
	__u32 hits;
};

struct ng_uid_act {
	__u8  action;       /* NG_ACT_ALLOW / NG_ACT_DENY (per-app default) */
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
	__u32 daddr;
	__u16 dport;
	__u8  proto;
	__u8  fam;
};

struct ng_event {
	__u64 ts_ns;
	__u32 pid;          /* tgid                               */
	__u32 uid;
	__u32 cookie;
	__u8  reason;       /* enum ng_evt_reason                 */
	__u8  fam;          /* 4 | 6                              */
	__u8  proto;        /* 6 | 17                             */
	__u8  pad;
	__u32 daddr4;       /* v4 (network order)                 */
	__u8  daddr6[16];   /* v6                                 */
	__u16 dport;        /* host order                         */
	__u32 rule_id;
	char  comm[16];
};

struct ng_port_owner {
	uint32_t uid;
	uint64_t ts_ns;
};

#define NG_UID_ANY 0xfffffffeU  /* wildcard-uid policy rows */

#define NG_EQ_SLOTS   2048
#define NG_EQ_RECSZ   128   /* room for ng_event + slack */

/* map names used by loader/daemon */
#define NG_MAP_FLAGS    "flags"
#define NG_MAP_POL4     "pol4"
#define NG_MAP_POL6     "pol6"
#define NG_MAP_UIDACT   "uid_action"
#define NG_MAP_EXEMPT   "exempt"
#define NG_MAP_RECENT   "recent"
#define NG_MAP_STATS    "stats"
#define NG_MAP_EVT      "events"

#endif /* _NETGATE_UAPI_H */
