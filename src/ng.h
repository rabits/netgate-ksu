/* SPDX-License-Identifier: GPL-2.0
 * netgate-ksu daemon internal declarations.
 */
#ifndef NETGATED_H
#define NETGATED_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <sys/socket.h>

#include "netgate_uapi.h"

#ifndef NG_RUNDIR
#define NG_RUNDIR       "/data/adb/netgate_ksu"
#endif
#define NG_MODDIR       "/data/adb/modules/netgate_ksu"
#define NG_BPFPIN       "/sys/fs/bpf/netgate"
#define NG_VERSION "3.0.0"
#define NG_SOCK         NG_RUNDIR "/api.sock"
#define NG_HTTP_PORT    50240
#define NG_TOKEN        NG_RUNDIR "/api.token"
#define NG_PIDFILE      NG_RUNDIR "/netgated.pid"
#define NG_MONITOR_LOG  NG_RUNDIR "/monitor.jsonl"
#define NG_HISTORY      NG_RUNDIR "/history.tsv"
#define NG_LEARNED      NG_RUNDIR "/learned.tsv"
#define NG_OWNERS       NG_RUNDIR "/owners.tsv"
#define NG_DAEMON_LOG   NG_RUNDIR "/netgated.log"
/* the companion app (companion/): package and provider authority */
#define NG_COMPANION    "io.stateoftheart.netgate"
#ifndef NG_PACKAGES_LIST
#define NG_PACKAGES_LIST "/data/system/packages.list"
#endif

/* cgroup hooks netgate attaches: connect4/6, sendmsg4/6, egress,
 * recvmsg4/6 (bp.c SECMAP order = attach_mask bit) */
#define NG_CGROUP_PROGS 8

#define NG_UID_NONE     0xffffffffu   /* unknown / not resolvable */
/* uid filter for the "system" bucket: every uid below NG_FIRST_APP_UID */
#define NG_UID_SYS      0xfffffffdu

/* uid filter match: NG_UID_NONE = all, NG_UID_SYS = privileged uids */
static inline int ng_uid_match(uint32_t uid, uint32_t filter)
{
	return filter == NG_UID_NONE || uid == filter ||
	       (filter == NG_UID_SYS && uid < NG_FIRST_APP_UID);
}

/* uid belongs to the app with this app id (its uid for the first user):
 * the app itself, its copy for another Android user, or its SDK sandbox */
static inline int ng_same_app(uint32_t uid, uint32_t app_id)
{
	uint32_t a = uid % 100000;
	return uid >= NG_FIRST_APP_UID && uid < NG_UID_SYS &&
	       (a == app_id || (a >= 20000 && a < 30000 && a - 10000 == app_id));
}

#define NG_MAX_UPSTREAM 4
#define NG_DNS_NETS     4   /* networks the gate holds own upstream sockets for */
#define NG_UP_SLOTS     (NG_MAX_UPSTREAM * (1 + NG_DNS_NETS))
#define NG_MAX_APPS     1024
#define NG_MAX_HOSTS_PER_APP 512
#define NG_MAX_IPRULES  2048
#define NG_MAX_PKGS     4096
#define NG_MAX_LEARN    16384
#define NG_EVT_RING_CAP 4096          /* retained events */
#define NG_LEARN_FLOOR_DEFAULT_S 3600 /* learned IP lifetime floor */

/* ---------- util.c ---------- */
typedef struct { char *b; size_t len, cap; } sbuf;
void sb_init(sbuf *s);
void sb_free(sbuf *s);
void sb_puts(sbuf *s, const char *str);
void sb_putsz(sbuf *s, const char *str); /* escape for JSON string */
void sb_printf(sbuf *s, const char *fmt, ...);
void ng_log(const char *fmt, ...);
long long now_ms(void);   /* wall clock */
long long now_ns(void);   /* CLOCK_MONOTONIC == bpf_ktime_get_ns */
int read_file(const char *path, char **out, size_t *len);
int ng_possible_cpus(void); /* values in a per-CPU map ("0-7" -> 8) */
int write_file_atomic(const char *path, const char *buf, size_t len);
int stop_daemon(const char *pidfile, const char *comm, int timeout_ms);
const char *ip4str(uint32_t raw_net, char out[16]);      /* raw s_addr */
const char *ip6str(const uint8_t a[16], char out[46]);
int str2ip4(const char *s, uint32_t *raw_net);
int str2ip6(const char *s, uint8_t a[16]);
int run_sh(const char *cmd);
int run_sh_out(const char *cmd, char *out, size_t on); /* popen->log, returns exit */
int run_sh_stream(const char *cmd, void (*on_line)(char *, void *), void *ctx);
pid_t spawn_sh(const char *cmd, int *out_fd); /* scrubbed child, nonblocking stdout pipe */

/* ---------- json.c ---------- */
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
enum rule_action { ACT_DENY = 0, ACT_ALLOW = 1, ACT_ASK = 2, ACT_KILL = 3 };

typedef struct {
	char pattern[192];     /* "example.com" (name + subdomains) | "=exact.com" */
	int  exact;
	uint8_t proto;         /* 0 any */
	uint16_t port;         /* 0 any */
	enum rule_action action;
	long long expires_ms;  /* 0 = never */
	uint32_t rule_id;
	uint32_t hits;
	int      enabled;      /* 0 = kept for stats, not fed to planes */
	uint32_t once_hits;    /* budget: auto-disable after N hits; 0 = inf */
	long long last_hit_ms;
	long long created_ms;
	char     desc[96];
} host_rule;

typedef struct {
	char pkg[128];         /* package, "system" (uid<10000), "*", or "uid:<N>"
	                        * for a uid without a package */
	char label[64];
	enum rule_action def;  /* app mode when has_def */
	int has_def;           /* 0 = follows the global default */
	host_rule *hosts;
	int nhosts, cap_hosts;
	uint32_t uid_cache;    /* pol_app_uid() result while uid_gen matches */
	unsigned uid_gen;      /* the packages.list generation it was read at */
} app_rule;

typedef struct {
	uint32_t uid;          /* NG_UID_NONE = from pkg, or any uid if no pkg */
	char pkg[128];
	int  fam;              /* 4 | 6 */
	uint32_t ip4;          /* raw */
	uint8_t  ip6[16];
	uint8_t prefix;        /* cidr bits (32/128 = single address) */
	uint8_t proto;
	uint16_t port;
	enum rule_action action;
	long long expires_ms;
	uint32_t rule_id;
	uint32_t hits;
	int      enabled;
	uint32_t once_hits;
	long long last_hit_ms;
	long long created_ms;
	char     desc[96];
} ip_rule;

typedef struct {
	int mode_enforce;                 /* 0 monitor, 1 enforce */
	int dns_open_default;             /* answer names without a rule (default 1) */
	enum rule_action app_default;     /* mode of apps without an explicit one */
	int prompt_timeout_ms;            /* ask hold window */
	int on_timeout_allow;             /* 0 deny */
	char upstream[NG_MAX_UPSTREAM][64]; /* ip[:port] / [v6]:port */
	int n_upstream;
	int viz_retention_s;              /* Monitor network map history in
	                                     memory, seconds (0 = off) */
	int viz_capture;                  /* VIZ_CAP_*: when the map records */
	int upstream_network;             /* forward to the default network's own
	                                     DNS servers (DHCP); upstream[] is the
	                                     fallback (netdns.c) */
	int notify;                       /* NOTIFY_*: which refused addresses
	                                     raise a notification (comp.c) */
	int status_card;                  /* the permanent notification */
	long long cache_ttl_floor;        /* negative-cache seconds */
	long long learn_floor_s;          /* learned IP lifetime floor */

	app_rule apps[NG_MAX_APPS];
	int n_apps;
	ip_rule ipr[NG_MAX_IPRULES];
	int n_ipr;
	uint32_t next_rule_id;
} policy_t;

extern policy_t g_pol;

const char *pol_act_name(enum rule_action a);
int  pol_parse_act(const char *s, enum rule_action *out);
int  pol_load(const char *path);
void pol_save(const char *path);
int  pol_rescan_pkgs(void);
int  pol_pkgs_stale(void);                 /* packages.list was replaced */
uint64_t pol_pkg_sum(void);                /* differs when a package or uid does */
enum { OWN_RULES = 1, OWN_REUSED = 2 };
int  pol_owners_sync(void);                /* uids that went to another app */
void pol_owners_save(void);
const char *pol_canon_pkg(const char *pkg); /* "uid:N" -> its package */
uint32_t pol_uid_of(const char *pkg);      /* NG_UID_NONE unknown */
const char *pol_pkg_of_uid(uint32_t uid);  /* NULL unknown */
void pol_name_of_uid(uint32_t uid, char *out, size_t n);
int  pol_pkg_count(void);
int  pol_uid_pkg_count(uint32_t uid);
const char *pol_pkg_at(int i, uint32_t *uid);
uint32_t pol_app_uid(const app_rule *a);
app_rule *pol_app_find(const char *pkg);
enum rule_action pol_app_action(uint32_t uid, int *explicit_out);
int  pol_norm_host(const char *in, char *out, size_t n);
int  host_rule_match(const host_rule *hr, const char *name);
int  pol_match_dns(uint32_t uid, const char *qname, enum rule_action *act,
                   uint32_t *rule_id);    /* 1 matched */
host_rule *pol_find_host(uint32_t rule_id, app_rule **owner);
ip_rule *pol_find_ip(uint32_t rule_id);
uint32_t pol_ip_rule_uid(const ip_rule *r);
int pol_ip_in_rule(const ip_rule *r, int fam, const void *addr);
ip_rule *pol_ip_cover(uint32_t uid, int fam, const void *addr);
int  pol_add_rule_json(const char *json, size_t len, char *err, size_t errl,
                       uint32_t *id_out);
int  pol_del_rule(const char *id_spec, char *err, size_t errl);
int  pol_patch_rule_json(const char *json, size_t len, char *err, size_t errl);
int  pol_import_json(const char *buf, size_t len, char *err, size_t errl);
int  pol_left_out(void);                   /* rules an old policy could not place */
void pol_sweep(void);
void pol_note_hits(uint32_t rule_id, uint32_t n);
void pol_json_dump(sbuf *o);
void pol_dump_ip_rule(sbuf *o, const ip_rule *r);
void pol_dump_host_rule(sbuf *o, const host_rule *hr);
void pol_ip_dest_str(const ip_rule *r, char *out, size_t n);
int  pol_take_dirty(void);
void pol_mark_dirty(void);
void pol_counts(int *total, int *active);

/* ---------- plane.c (policy -> BPF maps, learned rows) ---------- */
void pol_apply_bpf(void);                 /* rebuild all map entries */
void bp_set_flags(void);
int  plane_learn(uint32_t uid, int fam, const void *addr, uint32_t rule_id,
                 long long ttl_s, const char *host);
int  plane_retro(uint32_t rule_id);       /* open already-known IPs */
void plane_sweep(void);
int  plane_count(void);
int  plane_dirty(void);
void plane_save(const char *path);
void plane_load(const char *path);        /* rows a rule still opens */
void plane_learned_json(sbuf *o, uint32_t uid_filter);
void bp_harvest_hits(void);

/* ---------- bp.c ---------- */
int  bp_load_object(const char *path);         /* maps + progs */
int  bp_attach_all(const char *cgroup_path);
int  bp_detach_named(const char *cgroup_path, int keep_own);
int  bp_count_named(const char *cgroup_path);
void bp_unpin_all(const char *dir);
int  bp_query_attached(void);                  /* bitmask of attached types */
int  bp_fd(const char *map_name);
int  bp_prog_fd(const char *sec);               /* loaded program by section */
int  bp_update(const char *map, const void *k, const void *v);
int  bp_delete(const char *map, const void *k);
int  bp_get(const char *map, const void *k, void *v);
int  bp_next(const char *map, const void *k, void *nk);
int  bp_dump(const char *map, void *keys, void *vals, int max, size_t ks, size_t vs);
int  bp_delete_many(const char *map, const void *keys, int n, size_t ks);
long sys_bpf(int cmd, void *attr, size_t size);
int  bp_fd_resolved(const char *name);
int  bp_ring_start(void);
int  bp_drain_events(void);                    /* event FIFO -> mon.c */
void bp_pin_all(const char *dir);
int  bp_ensure_attached(const char *cgroup_path); /* watchdog: 1 = all live */
int  bp_xt_ready(void);                        /* xt matchers loaded */

/* ---------- dns.c ---------- */
int  dns_gate_start(const char *bind4, int port);      /* loopback udp+tcp */
void dns_gate_stop(void);
int  dns_upstream_sync(void);   /* follow ng_upstreams(); 1 if it changed */
void dns_nets_sync(void);       /* follow the networks' own servers (netdns.c) */
int  dns_gate_fd4(void);
int  dns_gate_fd6(void);
int  dns_gate_tcp_fd(void);
int  dns_gate_tcp6_fd(void);
int  dns_upstream_fd(int i);
int  dns_gate_gen(void);
void dns_upstream_readable(int i);
void dns_gate_handle_udp(int fd, int fam);
void dns_gate_handle_tcp(int fd);
void dns_tick(void);                                   /* timeouts, retries */

int  dns_upstream_of_cookie(uint64_t cookie); /* gate upstream index or -1 */

/* ---------- viz.c (Monitor network map history, memory only) ---------- */
#define VIZ_DNS_ADDRS 2
#define VIZ_RETENTION_DEFAULT 600
/* when the map records (counting costs every packet a map update and the
 * daemon a read of the flows map per second, so by default only while
 * someone looks at it) */
enum { VIZ_CAP_AUTO = 0,   /* while the WebUI map is open, + VIZ_LINGER_MS */
       VIZ_CAP_ALWAYS,
       VIZ_CAP_OFF };
#define VIZ_LINGER_MS 60000
const char *viz_cap_name(int cap);
int  viz_cap_parse(const char *s);  /* -1 unknown */
int  viz_recording(void);           /* flags.acct follows this */
int  viz_check(void);               /* unit tests: 0 = internal lists agree */
enum { VIZ_VIA_FAIL = 0, VIZ_VIA_POLICY, VIZ_VIA_CACHE, VIZ_VIA_UPSTREAM,
       VIZ_VIA_TIMEOUT };
typedef struct {
	uint32_t uid, rule_id;
	const char *qname;
	uint16_t qtype;
	int verdict, via, asked;      /* NG_DNS_*, VIZ_VIA_*, held for a prompt */
	const char *server;           /* upstream that answered / timed out */
	long long arrived_ms;
	uint8_t rcode;
	int nans, n_addr;             /* A/AAAA records; the first kept */
	uint8_t afam[VIZ_DNS_ADDRS];
	uint8_t addr[VIZ_DNS_ADDRS][16];
} viz_dns_t;
void viz_tick(long long now);     /* reads the flows map once a second */
void viz_clear(void);
void viz_dns(const viz_dns_t *d);
void viz_json(sbuf *o, long long t0, long long t1, uint32_t uid_filter,
              int want_series, int flow_limit, int dns_limit);
void viz_set_gate_lookup(int (*fn)(uint64_t));

/* ---------- netdns.c ---------- */
/* one network netd resolves for, and the servers it was given */
typedef struct {
	uint32_t netid;
	int n;
	char srv[NG_MAX_UPSTREAM][64];
} ng_net;
int  ng_upstreams(const char (**list)[64]); /* effective default upstreams */
void ng_upstreams_each(void (*cb)(const char *srv, void *ctx), void *ctx);
                                             /* those and every network's own */
void netdns_tick(long long now);             /* route probe + async dumpsys */
int  netdns_fd(void);                        /* the dump's pipe or -1 */
void netdns_kick(void);                      /* setting turned on: look now */
int  netdns_pending(void);                   /* the network's servers are being
                                                looked up; asking hurries it */
int  netdns_net(uint32_t netid, const char (**list)[64]); /* its servers, 0 none */
int  netdns_of(uint32_t netid, long long since_ms, const char (**list)[64],
               int *pending);                /* same for a lookup; may ask for a dump */
void netdns_json(sbuf *o);                   /* fields inside "dns":{...} */
int  netdns_parse(const char *dump, const char *iface, char out[][64], int max);
int  netdns_parse_nets(const char *dump, ng_net out[], int max);
void netdns_set_for_test(const char *iface, char srv[][64], int n);
void netdns_nets_for_test(const ng_net *nn, int n);
void dns_prompt_decided(uint32_t prompt_id, int allow, uint32_t rule_id);
const char *dns_last_error(void);
const char *dns_verdict_name(int v);
int  dns_decide(uint32_t uid, const char *qname, uint32_t *rule_id);
typedef void (*dns_addr_cb)(const char *host, int fam, const uint8_t *addr,
                            long long ttl_left_s, void *ctx);
void dns_cache_foreach(dns_addr_cb cb, void *ctx);
void dns_stats_json(sbuf *o);
/* test hooks: uid and network (netId, 0 none) of a gate client port
 * (default: the dns_port map the egress hook fills) */
extern uint32_t (*dns_uid_of_port)(uint16_t port);
extern uint32_t (*dns_netid_of_port)(uint16_t port);
/* test hook: mark an upstream socket for its network (default: SO_MARK) */
extern int (*dns_mark_socket)(int fd, uint32_t netid);

/* ---------- mon.c ---------- */
typedef struct {
	long long ts_ms;
	uint32_t uid, pid;
	uint32_t rule_id;
	uint8_t reason, fam, proto, sub;
	uint16_t dport;
	uint16_t qtype;
	char comm[16];
	char host[192];          /* learned ip->host / DNS qname or "" */
	char ipstr[46];
	char pkg[128];
	uint8_t former;          /* of the app that had this uid before */
	uint8_t pay[76];         /* raw packet sample (DNS queries) */
	uint16_t pay_len;
} mon_evt;

void mon_init(void);
void mon_push(const struct ng_event *e);
void mon_push_dns(uint32_t uid, const char *qname, uint16_t qtype, int verdict,
                  uint32_t rule_id, const uint8_t *q, size_t qlen);
void mon_json(sbuf *o, long long since_ms, int limit, uint32_t uid_filter);
void mon_totals(unsigned long long *allowed, unsigned long long *denied);
void mon_stats_json(sbuf *o);
void mon_agg_json(sbuf *o, long long since_ms);
void mon_flush_file(const char *path);
void mon_clear(void);
void mon_forget(uint32_t app_id);
const char *mon_reason_name(uint8_t r);

/* ip -> host memory for enrichment and retro-apply (dns.c feeds) */
void iphost_learn(uint32_t uid, int fam, const void *addr, const char *host,
                  long long ttl_ms);
const char *iphost_lookup(uint32_t uid, int fam, const void *addr);
typedef void (*iphost_cb)(uint32_t uid, const char *host, int fam,
                          const uint8_t *addr, long long ttl_left_s, void *ctx);
void iphost_foreach(uint32_t uid_filter, iphost_cb cb, void *ctx);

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
const prompt *prompt_find(uint32_t id);
void prompt_answer(uint32_t id, int allow, uint32_t rule_id);
void prompt_settle(uint32_t uid, const char *host, int allow, uint32_t rule_id);
void mon_prompts_json(sbuf *o);
void prompts_expire(int timeout_ms, int allow_on_timeout);

/* ---------- comp.c (companion app: notifications) ---------- */
enum { NOTIFY_OFF = 0,  /* never ask */
       NOTIFY_ASK = 1,  /* only apps in ask mode */
       NOTIFY_ALL = 2 };/* and apps that just follow the deny default */
const char *notify_name(int n);
int  notify_parse(const char *s);            /* -1 unknown */
int  comp_init(void);                        /* inotify fd, -1 failed */
int  comp_fd(void);
void comp_on_event(void);
void comp_tick(long long now);
void comp_stop(void);
void comp_clear(void);
int  comp_installed(void);
/* an address no rule covers was refused (asked 0) or is held (1);
 * host may be empty, then ip is the name */
void comp_note(uint32_t uid, const char *host, const char *ip, int asked);
void comp_forget(uint32_t uid, const char *host);
void comp_forget_app(uint32_t app_id);
void comp_traffic(unsigned long long *rx, unsigned long long *tx);
void comp_asks_json(sbuf *o, uint32_t uid);
int  comp_answer(uint32_t uid, const char *decision, jval *dests, sbuf *o);
void comp_goto_json(sbuf *o);                /* page to open: {id,pkg} or null */
void comp_json(sbuf *o);                     /* "companion":{...} */

/* ---------- hist.c (per-app destination history) ---------- */
enum hist_kind { HK_DNS = 1, HK_CONN = 2 };
void hist_note(uint32_t uid, const char *host, int fam, const void *addr,
               uint8_t proto, uint16_t port, int allowed, int kind,
               uint32_t rule_id);
void hist_load(const char *path);
void hist_save(const char *path);
int  hist_dirty(void);
void hist_clear(uint32_t uid);           /* uid filter (ng_uid_match) */
void hist_forget(uint32_t app_id);       /* its uid went to another app */
void hist_apps_json(sbuf *o, const char *query);
void hist_app_json(sbuf *o, uint32_t uid);
int  hist_count(void);

/* ---------- fw.c ---------- */
int  fw_rebuild(int enforce);    /* install DD chains + OUTPUT jump */
void fw_remove(void);
int  fw_watchdog_check(void);   /* 1 ok; 0 reinstalled; -1 fail */
void fw_status_json(sbuf *o);
char *fw_build(int v6, int enforce, int use_xt);   /* restore blob (tests) */
extern int (*fw_sh)(const char *cmd, const char *input, char *out, size_t on);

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
void radio_poll(void);
void radio_get(radio_state *st);
void radio_mark_desired(const char *what, int on);
void radio_json(sbuf *o);
int  radio_set(const char *what, int on);
void radio_save_desired(const char *path);
void radio_load_desired(const char *path);
int  radio_mount_status_json(sbuf *o);
void radio_bind_watch(void);
int  radio_unlock_run(int timeout_s, const char *desired_path);
void radio_reconcile(const char *desired_path);
int  ng_abx_secure_file(const char *path, int check_only);
#define NG_ABX_PIN 1 /* rewrite the radio keys for an offline cold boot */
int  ng_abx_pin_buf(const unsigned char *in, size_t n, int flags,
                    unsigned char **out, size_t *outn);
int  ng_prop_pin_buf(const unsigned char *in, size_t n,
                     unsigned char **out, size_t *outn);
int  ng_prop_pin_file(const char *path, int check_only);
int  ng_write_atomic_at(const char *dir, const char *name, const void *buf,
                        size_t len, int uid, int gid, int mode);
int  conf_flag(const char *key, int dflt);
void radio_redrive(void);
void radio_monitor_only(void); /* no boot restore: the radios are Android's */

/* ---------- persist.c ---------- */
void persist_set_paths(const char *users, const char *pdir, const char *preal,
                       int test_mode);
int  persist_init(void);
int  persist_fd(void);
void persist_on_event(void);
void persist_tick(long long now);
void persist_flush(void);
int  persist_pending(void);
void persist_json(sbuf *o);

/* ---------- api.c ---------- */
int  api_start(const char *sockpath);
int  api_start_http(int port);
int  api_listen_fd(void);
int  api_http_fd(void);
void api_accept(void);
void api_http_accept(void);
int  api_http_drain(void);
void api_stop(void);
int  ctl_run(const char *sockpath, const char *method, const char *body);

/* ---------- netdpatch.c ---------- */
#define NG_NETD_STATE NG_RUNDIR "/netd_overlay" /* what install/boot made of netd */
enum { NP_ERROR = 0, NP_STOCK = 1, NP_PATCHED = 2, NP_UNKNOWN = 3 }; /* image state */
enum { NPR_OK = 0, NPR_UNKNOWN = 1, NPR_ERROR = 2 };                /* exit codes */
/* write the overlay of netd `in` to `out` (NULL: only check); msg says why */
int  ng_netd_patch(const char *in, const char *out, char *msg, size_t mn);
int  ng_netd_classify(const char *path, char *profile, size_t pn);
void netd_status_json(sbuf *o);

/* ---------- route.c ---------- */
typedef struct {
	const char *policy_path;
	const char *desired_path;
	long long start_ms;
	int attach_mask;
	int anchor_fails;
	int panic_airplane;
	int no_radio;
	int boot_early;     /* root came with the boot: no airplane-first boot */
	char root[16];      /* root manager the scripts found (magisk / ksu) */
	char bpf_err[128];
} daemon_state;
extern daemon_state g_d;
int  api_route(const char *method, const char *body, size_t blen, sbuf *out);
void policy_changed(int rebuild_fw);     /* save + DD refresh after edits */
int  owners_sync(void);                  /* pol_owners_sync() + save */
void packages_sync(int force);           /* follow packages.list */

/* ---------- main.c ---------- */
extern volatile int g_stop;

#endif
