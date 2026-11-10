/* SPDX-License-Identifier: GPL-2.0
 * netgate-ksu daemon internal declarations.
 */
#ifndef NETGATED_H
#define NETGATED_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <sys/socket.h>

#include "netgate_uapi.h"

#define NG_RUNDIR       "/data/adb/netgate_ksu"
#define NG_BPFPIN       "/sys/fs/bpf/netgate"
#define NG_SOCK         NG_RUNDIR "/api.sock"
#define NG_HTTP_PORT    50240
#define NG_TOKEN        NG_RUNDIR "/api.token"
#define NG_PIDFILE      NG_RUNDIR "/netgated.pid"
#define NG_MONITOR_LOG  NG_RUNDIR "/monitor.jsonl"
#define NG_DAEMON_LOG   NG_RUNDIR "/netgated.log"

#define NG_MAX_UPSTREAM 4
#define NG_MAX_HOSTS    256
#define NG_MAX_APPS     1024
#define NG_MAX_IPRULES  2048
#define NG_EVT_RING_CAP 4096          /* retained events */

/* ---------- util.c ---------- */
typedef struct { char *b; size_t len, cap; } sbuf;
void sb_init(sbuf *s);
void sb_free(sbuf *s);
void sb_puts(sbuf *s, const char *str);
void sb_putsz(sbuf *s, const char *str); /* escape for JSON string */
void sb_printf(sbuf *s, const char *fmt, ...);
void ng_log(const char *fmt, ...);
long long now_ms(void);
long long now_ns(void);
int read_file(const char *path, char **out, size_t *len);
int write_file_atomic(const char *path, const char *buf, size_t len);
const char *ip4str(uint32_t raw_net, char out[16]);      /* raw s_addr */
const char *ip6str(const uint8_t a[16], char out[46]);
int str2ip4(const char *s, uint32_t *raw_net);
int str2ip6(const char *s, uint8_t a[16]);
int run_sh(const char *cmd);
int run_sh_out(const char *cmd, char *out, size_t on); /* popen->log, returns exit */
int run_sh_stream(const char *cmd, void (*on_line)(char *, void *), void *ctx);

/* ---------- json.c (tiny parser + builders used by pol.c) ---------- */
typedef struct jval {
	char kind; /* 'O' object, 'A' array, 'S' string, 'N' number, 'B' bool, 'Z' null */
	char *key;
	struct jval *child, *next;
	char *str;
	double num;
} jval;
jval *json_parse(const char *buf, size_t len);
void json_free(jval *v);
jval *jobj_get(jval *obj, const char *key);
const char *jstr(jval *obj, const char *key);
double jnum(jval *obj, const char *key, double dflt);
int jbool(jval *obj, const char *key, int dflt);

/* ---------- pol.c ---------- */
enum rule_action { ACT_DENY = 0, ACT_ALLOW = 1, ACT_ASK = 2 };

typedef struct {
	char pattern[192];     /* "example.com" (suffix) or "=exact.com" or "any" */
	int  exact;
	uint8_t proto;         /* 0 any */
	uint16_t port;         /* 0 any */
	enum rule_action action;
	long long expires_ms;  /* 0 = never */
	uint32_t rule_id;
	uint32_t hits;
	int      enabled;      /* 0 = kept for stats, not fed to planes */
	uint32_t once_hits;    /* budget: auto-disable after N hits; 0 = ∞ */
	long long last_hit_ms;
	char     desc[96];
} host_rule;

typedef struct {
	char pkg[128];
	uint32_t uid_base;     /* from pm list -U (user 0) */
	char label[64];
	enum rule_action def;  /* per-app default when no host rule matches */
	int enabled;           /* rule present at all (else system default) */
	host_rule hosts[NG_MAX_HOSTS >> 4];
	int nhosts;
} app_rule;

typedef struct {
	uint32_t uid;          /* UINT32_MAX = any-of-app (uid resolved from pkg) */
	char pkg[128];
	int  fam;              /* 4 | 6 */
	uint32_t ip4;          /* raw */
	uint8_t  ip6[16];
	uint8_t prefix;        /* cidr bits, 0 -> exact ip (v4<=32 v6<=128 exact) */
	uint8_t proto, _p;
	uint16_t port;
	enum rule_action action;
	long long expires_ms;
	uint32_t rule_id;
	uint32_t hits;
	int      enabled;
	uint32_t once_hits;
	long long last_hit_ms;
	char     desc[96];
} ip_rule;

typedef struct {
	int mode_enforce;                 /* 0 monitor, 1 enforce */
	int dns_open_default;             /* gate answers any app query (default 1) */
	enum rule_action app_default;     /* default for uids w/o rule */
	int prompt_timeout_ms;            /* ask hold window */
	int on_timeout_allow;             /* 0 deny */
	char upstream[NG_MAX_UPSTREAM][64]; /* ip[:port] */
	int n_upstream;
	long long cache_ttl_floor;        /* min TTL seconds, default 60 */
	int learn_allow;                  /* dns answers auto-install tmp allows (ask-mode glue) */


	app_rule apps[NG_MAX_APPS];
	int n_apps;
	ip_rule ipr[NG_MAX_IPRULES];
	int n_ipr;
	uint32_t next_rule_id;

	/* pkg -> uid resolution cache */
	struct { char pkg[128]; uint32_t uid; } pkgmap[NG_MAX_APPS];
	int n_pkgmap;
} policy_t;

extern policy_t g_pol;

int  pol_load(const char *path);
void pol_save(const char *path);
void pol_apply_bpf(void);                 /* rebuild all map entries */
int  pol_rescan_pkgs(void);               /* pm list packages -U */
uint32_t pol_uid_of(const char *pkg);      /* 0xffffffff unknown */
const char *pol_pkg_of_uid(uint32_t uid);  /* NULL unknown */
int  pol_add_rule_json(const char *json, size_t len, char *err, size_t errl);
int  pol_del_rule(const char *id_spec, char *err, size_t errl);
void pol_sweep_learn(void);
void pol_sweep(void);               /* expire learned IP entries */
int  pol_match_dns(uint32_t uid, const char *qname, enum rule_action *act,
                   uint32_t *rule_id);    /* 1 matched */
void pol_note_hits(uint32_t rule_id, uint32_t n);
void pol_json_dump(sbuf *o);
int  pol_patch_rule_json(const char *json, size_t len, char *err, size_t errl);
int  pol_import_json(const char *buf, size_t len, char *err, size_t errl);
int  pol_take_dirty(void);
void pol_counts(int *total, int *active);
int  host_rule_match(const host_rule *hr, const char *name);

/* learned ip->host mapping for event enrichment (dns.c feeds, mon.c reads) */
void iphost_learn(int fam, const void *addr, const char *host, long long ttl_ms);
const char *iphost_lookup(int fam, const void *addr);

/* ---------- bp.c ---------- */
int  bp_load_object(const char *path);         /* maps + progs */
int  bp_attach_all(const char *cgroup_path);
void bp_detach_all(const char *cgroup_path);
int  bp_query_attached(void);                  /* bitmask of attached types */
int  bp_fd(const char *map_name);              /* map fd by name */
int  bp_update(const char *map, const void *k, const void *v);
int  bp_delete(const char *map, const void *k);
int  bp_get(const char *map, const void *k, void *v);
int  bp_next(const char *map, const void *k, void *nk);
long sys_bpf(int cmd, void *attr, size_t size);
int bp_fd_resolved(const char *name);
void bp_set_flags(void);
void bp_install_policy_entries(void);          /* from g_pol + learned cache */
int  bp_add_learn(uint32_t uid, int fam, const void *addr, uint8_t proto,
                  uint16_t port, long long expires_ms, uint32_t rule_id, int deny);
void bp_clear_learn(void);
int  bp_ring_fd(void);
int  bp_ring_start(void);
int  bp_drain_events(void);                    /* consume ring -> mon.c */
void bp_pin_all(const char *dir);
int  bp_verify_attach(void);                   /* watchdog check */
int  bp_reload_egress_only(void);

/* ---------- dns.c ---------- */
int  dns_gate_start(const char *bind4, int port);      /* loopback udp+tcp */
void dns_gate_stop(void);
int  dns_gate_fd4(void);
int  dns_gate_fd6(void);
int  dns_gate_tcp_fd(void);
int  dns_upstream_fd(int i);
void dns_upstream_readable(int i);
void dns_prompt_decided(uint32_t prompt_id, int allow);
void dns_tick(void);
void dns_gate_handle_udp(int fd, int fam);             /* recvmsg+mark */
void dns_gate_handle_tcp(int fd);
void dns_tick(void);                                   /* timeouts, holds */
const char *dns_last_error(void);

/* ---------- mon.c ---------- */
typedef struct {
	long long ts_ms;
	uint32_t uid, pid;
	uint32_t rule_id;
	uint8_t reason, fam, proto;
	uint16_t dport;
	char comm[16];
	char host[192];          /* learned ip->host or "" */
	char ipstr[46];
	char pkg[128];
	uint8_t pay[76];           /* raw packet sample (DNS queries) */
	uint16_t pay_len;
} mon_evt;

void mon_init(void);
void mon_push(const struct ng_event *e);
void mon_json(sbuf *o, long long since_ms, int limit);
void mon_stats_json(sbuf *o);
void mon_agg_json(sbuf *o, long long since_ms);
void bp_harvest_hits(void);
void mon_note_payload(uint32_t uid, const char *host, const uint8_t *pay,
                      uint16_t len);
void mon_flush_file(const char *path);
void mon_clear(void);              /* append to jsonl */

/* prompts (ask-hold decisions) */
typedef struct prompt {
	uint32_t id;
	long long created_ms;
	uint32_t uid;
	char pkg[128];
	char host[192];
	char qtype[8];           /* A/AAAA */
	int  decided;            /* 0 pending 1 allow 2 deny */
	struct prompt *next;
} prompt;
void prompt_new(uint32_t uid, const char *host, const char *qtype, uint32_t *pid_out);
int  prompt_get(uint32_t id, int *decided, long long *created);
void prompt_answer(uint32_t id, int allow);
void mon_prompts_json(sbuf *o);
void prompts_expire(int timeout_ms, int allow_on_timeout);

/* ---------- fw.c ---------- */
int  fw_apply(void);            /* install DD chains + OUTPUT jump */
int  fw_apply_mode(int enforce);
int  fw_rebuild(int enforce);    /* same, with mode-correct chain tail */
void fw_remove(void);
int  fw_watchdog_check(void);   /* 1 ok; 0 reinstalled; -1 fail */
void fw_status_json(sbuf *o);
void fw_mirror_update(void);    /* rebuild DD_MIRROR from policy udp rules */

/* ---------- radio.c ---------- */
typedef struct {
	int airplane_on;          /* effective runtime state */
	int wifi_on;
	int mobile_on;
	int desired_airplane_off; /* what the user had before reboot */
	int desired_wifi, desired_mobile;
	char sim_state[32];
} radio_state;
int  g_radio_snap_airplane_on(void);
void radio_poll(void);                 /* refresh from settings/props */
void radio_get(radio_state *st);
void radio_mark_desired(const char *what, int on);
void radio_json(sbuf *o);
int  radio_set(const char *what, int on);  /* airplane|wifi|mobile: toggle + desired */
void radio_save_desired(const char *path);
void radio_load_desired(const char *path);
int  radio_mount_status_json(sbuf *o);     /* bind markers */
void radio_bind_watch(void);
int  radio_unlock_run(int timeout_s, const char *desired_path);
void radio_reconcile(const char *desired_path);

/* ---------- sync.c ---------- */
int  ng_abx_secure_file(const char *path);
int  conf_flag(const char *key, int dflt);
void radio_redrive(void);

/* ---------- api.c ---------- */
int  api_start(const char *sockpath);
int  ctl_run(const char *sockpath, const char *method, const char *body);
void api_accept(void);
int  api_http_drain(void);
void api_handle_conn(int fd);
void api_stop(void);

/* ---------- main.c ---------- */
extern volatile int g_stop;
void daemon_status_json(sbuf *o);
int  api_route(const char *method, const char *body, size_t blen, sbuf *out);

#endif
