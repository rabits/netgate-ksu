/* SPDX-License-Identifier: GPL-2.0
 * radio.c — runtime radio state (airplane/wifi/mobile), desired-state
 * persistence across reboots, bind-mount visibility.
 *
 * The tmpfs bind layer (netgate-airplane lineage) keeps real /data pinned to
 * airplane-ON; everything we observe/modify here is the runtime layer. The
 * desired file lives in the module dir (real /data, unaffected by binds)
 * and records what the user had enabled when the phone last ran with the
 * firewall up — so the next boot can restore exactly that after rules are
 * installed.
 */
#include "ng.h"
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __BIONIC__
#include <sys/system_properties.h>
#endif


int radio_reconciled_stable(void);
static radio_state g_radio = { 1, 0, 0, 1, 0, 0, "ABSENT" };

static int g_autounlock = 1;
static const char *g_dp;                 /* desired path for immediate persist */
static int g_prev_ap, g_prev_wf, g_prev_mb, g_prev_valid;
static long long g_cand_since;           /* candidate (post-transition) age base */
static int g_cand_ap, g_cand_wf, g_cand_mb;
static int g_restored;   /* the ONE boot restore has completed (or gave up) */
static long long g_toggleable_try;

/* Runtime session needs the "wifi" token back in the toggleable list
 * whenever WiFi is (or should be) part of the state — ConnectivityService
 * clamps WiFi off within seconds under airplane mode without it. Writes
 * land on the tmpfs shadow; the hand-off sanitizer strips the token again,
 * so the REAL files stay relight-proof for the next boot. */
static void ensure_wifi_toggleable(void)
{
	extern long long now_ms(void);
	long long now = now_ms();
	if (g_toggleable_try && now - g_toggleable_try < 30000)
		return;
	g_toggleable_try = now;
	run_sh("settings put global airplane_mode_toggleable_radios "
	       "bluetooth,wifi >/dev/null 2>&1 || true");
}
static long long g_conf_checked;
extern int conf_flag(const char *key, int dflt); /* util.c */
static void conf_refresh(void)
{
	extern long long now_ms(void);
	long long now = now_ms();
	if (g_conf_checked && now - g_conf_checked < 5000)
		return;
	g_conf_checked = now;
	g_autounlock = conf_flag("AUTO_UNLOCK", 1);
}
extern long long now_ms(void);
static long long g_last_issue_ms;   /* stamped by every radio we apply */
static long long g_start_ms;        /* first use: init lazily in poll */
static int g_tracked_adopt;         /* user change adopted, needs persist */

static int settings_get_int(const char *name, int dflt)
{
	char cmd[160], out[64];
	/* /data/system/users/0/settings_global.xml is Android binary XML on
	 * this release — file scraping never matched; go through the
	 * framework CLI. */
	snprintf(cmd, sizeof cmd, "/system/bin/settings get global %s", name);
	int rc = run_sh_out(cmd, out, sizeof out);
	if (rc != 0 || !out[0])
		return dflt;
	if (!strcmp(out, "null"))
		return dflt;
	return atoi(out);
}

static void prop_get(const char *key, char *out, size_t n)
{
	char cmd[160];
	snprintf(cmd, sizeof cmd, "/system/bin/getprop %s", key);
	if (run_sh_out(cmd, out, n) != 0)
		out[0] = 0;
}

void radio_load_desired(const char *path)
{
	char *buf;
	size_t len = 0;
	if (read_file(path, &buf, &len) < 0) {
		/* First boot under the module (or state wiped): synthesize the
		 * desired state from config/unlock.conf defaults and persist it,
		 * so the tick reconciler — not just service.sh's one-shot unlock
		 * step — converges the radios even if that step races a slow
		 * ConnectivityService. */
		char *cf = NULL;
		if (read_file("/data/adb/modules/netgate_ksu/config/unlock.conf",
		              &cf, NULL) >= 0 && cf) {
			if (strstr(cf, "UNLOCK_NETWORK=1"))
				g_radio.desired_airplane_off = 1;
			if (strstr(cf, "UNLOCK_WIFI=1"))
				g_radio.desired_wifi = 1;
			if (strstr(cf, "UNLOCK_MOBILE=1"))
				g_radio.desired_mobile = 1;
			free(cf);
			radio_save_desired(path);
		}
		return;
	}
	jval *j = json_parse(buf, len);
	free(buf);
	if (!j)
		return;
	/* field semantic: desired_airplane_off = "airplane should be OFF" = network on */
	g_radio.desired_airplane_off = jbool(j, "network_on", 1);
	g_radio.desired_wifi = jbool(j, "wifi", 0);
	g_radio.desired_mobile = jbool(j, "mobile", 0);
	json_free(j);
}

void radio_save_desired(const char *path)
{
	sbuf o;
	sb_init(&o);
	sb_printf(&o, "{\"version\":1,\"network_on\":%s,\"wifi\":%s,\"mobile\":%s,"
	            "\"saved_ms\":%lld}\n",
	          g_radio.desired_airplane_off ? "true" : "false",
	          g_radio.desired_wifi ? "true" : "false",
	          g_radio.desired_mobile ? "true" : "false",
	          now_ms());
	write_file_atomic(path, o.b, o.len);
	sb_free(&o);
}

void radio_poll(void)
{
	char apm[92] = "";
	prop_get("persist.radio.airplane_mode_on", apm, sizeof apm);
	int ap_settings = settings_get_int("airplane_mode_on", 0);
	g_radio.airplane_on = ap_settings || !strcmp(apm, "true") || !strcmp(apm, "1");
	g_radio.wifi_on = settings_get_int("wifi_on", 0) != 0;
	g_radio.mobile_on = settings_get_int("mobile_data", 0) != 0;
	char sim[92];
	prop_get("gsm.sim.state", sim, sizeof sim);
	snprintf(g_radio.sim_state, sizeof g_radio.sim_state, "%s", sim);

	/* track user intent continuously: while the firewall is up, whatever
	 * the radios are set to IS the desired state for next boot. Frozen
	 * while boot-locked exists (boot pipeline forces airplane on before
	 * unlocking to the real desired state). */
	conf_refresh();
	/* Transition-based intent tracking (user spec: "only monitors to save
	 * if changed"). We persist a new desired ONLY when the observed radio
	 * state CHANGED by itself (we did not issue it) and the post-change
	 * value then remains stable ~12 s. Pure mismatches against an old
	 * disk desired are never adopted during the restore window — that is
	 * exactly what we are about to fix. Adopting on transitions makes the
	 * user's click durable even under a quick reboot (observed 2026-11-10:
	 * click -> CS clamp 4 s later -> reboot -> adoption-of-clamp lost the
	 * click); the click itself is adopted and saved within one sweep, the
	 * transient clamp-back cannot re-overwrite it unless it too persists.
	 */
	int changed_by_user = 0;
	if (!g_prev_valid) {
		g_prev_ap = g_radio.airplane_on;
		g_prev_wf = g_radio.wifi_on;
		g_prev_mb = g_radio.mobile_on;
		g_prev_valid = 1;
		g_cand_since = 0;
	} else if (!g_last_issue_ms || now_ms() - g_last_issue_ms > 20000) {
		if (g_radio.airplane_on != g_prev_ap ||
		    g_radio.wifi_on != g_prev_wf ||
		    g_radio.mobile_on != g_prev_mb) {
			changed_by_user = 1;
			g_prev_ap = g_radio.airplane_on;
			g_prev_wf = g_radio.wifi_on;
			g_prev_mb = g_radio.mobile_on;
		}
	}
	if (changed_by_user) {
		g_cand_since = 0; /* new transition restarts the settle timer */
	} else if (g_last_issue_ms && now_ms() - g_last_issue_ms <= 20000) {
		g_cand_since = 0; /* our own churn: prev below refreshes silently */
	}
	if (g_cand_since == 0 && !changed_by_user) {
		g_cand_ap = g_prev_ap; g_cand_wf = g_prev_wf; g_cand_mb = g_prev_mb;
		g_cand_since = now_ms();
	}
	/* settle window: after the restore completed (stable baseline exists)
	 * 12 s suffices; during the boot window require 30 s so framework
	 * pre-unlock churn cannot poison the one restore */
	long long settle = g_restored ? 12000 : 30000;
	if (changed_by_user) {
		g_cand_ap = g_radio.airplane_on;
		g_cand_wf = g_radio.wifi_on;
		g_cand_mb = g_radio.mobile_on;
		g_cand_since = now_ms();
	} else if (g_cand_since &&
	           now_ms() - g_cand_since >= settle &&
	           (g_radio.airplane_on != g_cand_ap ||
	            g_radio.wifi_on != g_cand_wf ||
	            g_radio.mobile_on != g_cand_mb)) {
		g_cand_ap = g_radio.airplane_on;
		g_cand_wf = g_radio.wifi_on;
		g_cand_mb = g_radio.mobile_on;
		g_cand_since = now_ms();
	} else if (g_cand_since &&
	           now_ms() - g_cand_since >= settle) {
		int want_off = !g_cand_ap;
		if (want_off != g_radio.desired_airplane_off ||
		    g_cand_wf != g_radio.desired_wifi ||
		    g_cand_mb != g_radio.desired_mobile) {
			ng_log("desired: tracking %d/%d/%d -> live", want_off,
			       g_cand_wf, g_cand_mb);
			g_radio.desired_airplane_off = want_off;
			g_radio.desired_wifi = g_cand_wf;
			g_radio.desired_mobile = g_cand_mb;
			if (g_dp)
				radio_save_desired(g_dp); /* immediate persist */
			if (g_radio.desired_wifi)
				ensure_wifi_toggleable();
		}
		g_cand_since = 0; /* one adoption per transition */
	}
}

void radio_mark_desired(const char *what, int on)
{
	if (!strcmp(what, "wifi")) g_radio.desired_wifi = on;
	else if (!strcmp(what, "mobile")) g_radio.desired_mobile = on;
	else if (!strcmp(what, "airplane")) g_radio.desired_airplane_off = !on;
}

int g_radio_snap_airplane_on(void) { return g_radio.airplane_on; }

void radio_get(radio_state *st)
{
	radio_poll();
	*st = g_radio;
}

int radio_set(const char *what, int on)
{
	char cmd[256];
	if (!strcmp(what, "airplane")) {
		snprintf(cmd, sizeof cmd,
		         "cmd connectivity airplane-mode %s >/dev/null 2>&1",
		         on ? "enable" : "disable");
	} else if (!strcmp(what, "wifi")) {
		snprintf(cmd, sizeof cmd,
		         "svc wifi %s >/dev/null 2>&1", on ? "enable" : "disable");
	} else if (!strcmp(what, "mobile")) {
		snprintf(cmd, sizeof cmd,
		         "svc data %s >/dev/null 2>&1", on ? "enable" : "disable");
	} else {
		return -1;
	}
	int rc = run_sh(cmd);
	g_last_issue_ms = now_ms();
	g_autounlock = 1; /* user acted through us: adopt-tracking on this session */
	radio_poll();
	return rc;
}

void radio_json(sbuf *o)
{
	radio_poll();
	sb_printf(o, "\"radio\":{\"airplane_on\":%s,\"wifi_on\":%s,\"mobile_on\":%s,"
	             "\"sim\":\"%s\",\"desired\":{\"network_on\":%s,\"wifi\":%s,"
	             "\"mobile\":%s}}",
	          g_radio.airplane_on ? "true" : "false",
	          g_radio.wifi_on ? "true" : "false",
	          g_radio.mobile_on ? "true" : "false",
	          g_radio.sim_state,
	          g_radio.desired_airplane_off ? "true" : "false",
	          g_radio.desired_wifi ? "true" : "false",
	          g_radio.desired_mobile ? "true" : "false");
}

/* bind-mount visibility: which of the pinned files are shadowed right now.
 * persistent_properties is guarded by the /data/property directory cover
 * (plus its alias to the real directory, without which session properties
 * cannot reach the disk) or, as a fallback, by a file bind. */
typedef struct { int pdir, pfile, alias, gset, sset, yset; } ng_mounts;
static void mounts_scan(ng_mounts *m)
{
	memset(m, 0, sizeof *m);
	FILE *mf = fopen("/proc/1/mounts", "r");
	if (!mf)
		mf = fopen("/proc/mounts", "r");
	if (!mf)
		return;
	char ln[512];
	while (fgets(ln, sizeof ln, mf)) {
		if (strstr(ln, " /data/property tmpfs "))
			m->pdir = 1;
		else if (strstr(ln, " /data/property/persistent_properties "))
			m->pfile = 1;
		else if (strstr(ln, " /dev/netgate/real_property "))
			m->alias = 1;
		else if (strstr(ln, " /data/system/users/0/settings_global.xml "))
			m->gset = 1;
		else if (strstr(ln, " /data/system/users/0/settings_secure.xml "))
			m->sset = 1;
		else if (strstr(ln, " /data/system/users/0/settings_system.xml "))
			m->yset = 1;
	}
	fclose(mf);
}
static int mounts_prop_ok(const ng_mounts *m) { return (m->pdir && m->alias) || m->pfile; }

int radio_mount_status_json(sbuf *o)
{
	ng_mounts m;
	mounts_scan(&m);
	int prop = mounts_prop_ok(&m), gset = m.gset, sset = m.sset, yset = m.yset;
	int ok = prop && gset && sset && yset;
	/* boot_pin: mount_netgate.sh wrote and verified the airplane-first
	 * values into the real files under the binds (state/boot_pin) */
	int pin_g = 0, pin_p = 0;
	FILE *pf = fopen("/data/adb/modules/netgate_ksu/state/boot_pin", "r");
	if (pf) {
		char ln[160];
		while (fgets(ln, sizeof ln, pf)) {
			if (!strncmp(ln, "settings_global ok ", 19))
				pin_g = 1;
			else if (!strncmp(ln, "persistent_properties ok ", 25))
				pin_p = 1;
		}
		fclose(pf);
	}
	/* what the next boot reads, checked live where it can be reached: a
	 * session .bak replaces settings_global.xml at boot, and the real
	 * property file sits behind the alias (paths in init's namespace) */
	struct stat bs;
	const char *bak = "/proc/1/root/data/system/users/0/settings_global.xml.bak";
	if (gset && stat(bak, &bs) == 0)
		pin_g = ng_abx_secure_file(bak, 1) == 0;
	if (m.pdir && m.alias)
		pin_p = ng_prop_pin_file("/proc/1/root/dev/netgate/real_property/persistent_properties", 1) == 0;
	sb_printf(o, "\"mounts\":{\"persistent_properties\":%s,"
	             "\"property_mode\":\"%s\","
	             "\"settings_global\":%s,\"settings_secure\":%s,"
	             "\"settings_system\":%s,\"all\":%s,\"boot_pin\":%s}",
	          prop ? "true" : "false",
	          m.pdir && m.alias ? "dir" : m.pfile ? "file" : m.pdir ? "dir-no-alias" : "none",
	          gset ? "true" : "false",
	          sset ? "true" : "false", yset ? "true" : "false",
	          ok ? "true" : "false", pin_g && pin_p ? "true" : "false");
	return ok;
}

/* ---- bind-pin watchdog -------------------------------------------------
 * Boot churn (vold re-links, apexd activation) can steal our binds even
 * after a successful mount. If the service mounted (marker present) but a
 * shadow is gone, re-run mount_netgate.sh in merge mode: it binds only the
 * missing targets and pins the real file under each new bind directly
 * (held fd + ABX sanitizer), so the next cold boot is guarded again. The
 * live radios are not touched: after the boot restore they are the user's.
 */
#define NG_MODDIR "/data/adb/modules/netgate_ksu"
void radio_bind_watch(void)
{
	static long long last = 0;
	struct timespec tb;
	clock_gettime(CLOCK_MONOTONIC, &tb);
	long long now = tb.tv_sec * 1000LL + tb.tv_nsec / 1000000;
	if (now - last < 20000)
		return;
	last = now;
	struct stat st;
	if (stat(NG_MODDIR "/state/mounted", &st) != 0)
		return; /* binds were never established this boot */
	/* all four targets must be shadowed — a partial bind set (one target
	 * stolen) leaves the framework writing to the real file unshielded */
	ng_mounts m;
	mounts_scan(&m);
	if (m.gset && m.sset && m.yset && mounts_prop_ok(&m))
		return; /* fully shadowed */
	ng_log("bind-pin lost (prop=%d/%d alias=%d global=%d secure=%d system=%d) — remounting (watchdog)",
	       m.pdir, m.pfile, m.alias, m.gset, m.sset, m.yset);
	int rc;
	run_sh("dmesg 2>/dev/null | grep -iE 'unmount|vold|apexd' | tail -3 "
	       ">> /data/adb/netgate_ksu/theft.log");
	rc = run_sh("NG_SINGLE_OK=1 MODDIR=" NG_MODDIR " sh " NG_MODDIR
	            "/scripts/mount_netgate.sh </dev/null >> " NG_MODDIR
	            "/netgate.log 2>&1");
	if (rc == 0)
		ng_log("bind-pin restored (watchdog)");
	else
		ng_log("bind-pin remount FAILED rc=%d — see netgate.log", rc);
}


/* ---- unlock: converge live radios onto desired, from the daemon ---------
 * Owns retries because ConnectivityService init re-asserts airplane for
 * several seconds after boot; a single `cmd` write is a suggestion until
 * CS is fully up. (Loop lives in radio_unlock_run below.)
 */

/* ---- radio reconciler ---------------------------------------------------
 * One pass: force every mismatched radio toward `desired`. Runs from the
 * poll loop so unlock survives ConnectivityService re-assertions, Honor
 * WLAN+ auto-offs and any other post-boot churn; boot-locked is removed
 * once reality matches intent. Intent tracking (radio_poll) additionally
 * demands 60 s of issue-quiet so transient states cannot poison desired.
 */
static int g_reconciled;

void radio_reconcile(const char *desired_path)
{
	g_dp = desired_path;
	radio_poll();
	int ap = g_radio.airplane_on, wf = g_radio.wifi_on, mb = g_radio.mobile_on;
	int want_ap_on = !g_radio.desired_airplane_off,
	    want_wf = g_radio.desired_wifi, want_mb = g_radio.desired_mobile;
	if (!g_autounlock) { want_ap_on = 1; want_wf = 0; want_mb = 0; }
	static int stable_hits;
	/* WiFi may legitimately ride airplane mode ON (user enables WiFi while
	 * offline) — restore it under airplane too. Cellular cannot: the radio
	 * is hardware-gated by airplane mode, so its state is only meaningful
	 * with airplane OFF. */
	int sim_present = strstr(g_radio.sim_state, "READY") ||
	                strstr(g_radio.sim_state, "LOADED");
	int miss = (ap != want_ap_on) || (wf != want_wf) ||
	           (want_ap_on == 0 && mb != want_mb && sim_present);
	if (!g_start_ms)
		g_start_ms = now_ms();
	extern long long now_ms(void);
	if (g_tracked_adopt) {
		/* persist an adoption from monitoring (any phase) */
		g_tracked_adopt = 0;
		radio_save_desired(desired_path);
	}
	/* The module touches radios exactly once per boot: it restores the
	 * saved session state (bounded retries, because ConnectivityService
	 * re-asserts airplane early in boot). After that window the user is
	 * sovereign — radio_poll only monitors and adopts changes into
	 * desired for the NEXT boot. Explicit user actions via our own UI
	 * call radio_redrive() and re-enter the (bounded) apply loop. */
	if (g_restored)
		return;
	if (now_ms() - g_start_ms > 120000) {
		g_restored = 1; /* window closed: monitoring from here on */
		radio_save_desired(desired_path);
		ng_log("radio: restore window closed — monitoring only");
		return;
	}
	if (!miss) {
		if (stable_hits < 2) stable_hits++; /* two agreeing reads */
		if (stable_hits >= 2) {
			g_reconciled = 1;
			g_restored = 1;
			unlink("/data/adb/netgate_ksu/boot-locked"); /* legacy marker */
			radio_save_desired(desired_path);
			ng_log("radio: restored/confirmed desired once — monitoring");
			if (g_radio.desired_wifi)
				ensure_wifi_toggleable();
		}
		return;
	}
	stable_hits = 0;
	if (want_wf && ap)
		ensure_wifi_toggleable(); /* enable will be clamped without the token */
	g_reconciled = 0;
	if (ap != want_ap_on) {
		if (want_ap_on == 0) {
			/* Belt & braces: `cmd connectivity` races ConnectivityService
			 * startup early in boot and its no-op leaves svc wifi blocked
			 * by the airplane radio gate. The settings write goes through
			 * the provider, which CS observes (canonical Settings-app
			 * path); the broadcast nudges legacy listeners. */
			run_sh("cmd connectivity airplane-mode disable >/dev/null 2>&1 || true");
			run_sh("settings put global airplane_mode_on 0 >/dev/null 2>&1 || true");
			run_sh("am broadcast -a android.intent.action.AIRPLANE_MODE "
			       "--ez state false >/dev/null 2>&1 || true");
			g_last_issue_ms = now_ms();
			radio_poll();
		} else {
			radio_set("airplane", want_ap_on);
		}
		return;
	}
	if (wf != want_wf)
		radio_set("wifi", want_wf);
	if (want_ap_on == 0 && mb != want_mb)
		radio_set("mobile", want_mb);
}

/* Boot-time root (Magisk): the firewall is up before any app runs, so the
 * boot is not airplane-first and there is nothing to restore: the radios are
 * Android's from the start. Changes are still tracked, our own buttons still
 * apply (radio_redrive) and a PANIC still forces airplane mode. */
void radio_monitor_only(void)
{
	g_restored = 1;
}

void radio_redrive(void)
{
	g_restored = 0;
	g_start_ms = now_ms();
	g_reconciled = 0;
}

int radio_reconciled_stable(void)
{
	extern long long now_ms(void);
	if (!g_reconciled)
		return 0;
	return (now_ms() - g_last_issue_ms) > 60000;
}
int radio_unlock_run(int timeout_s, const char *desired_path)
{
	radio_reconcile(desired_path);
	if (g_reconciled)
		return 0;
	for (int t = 0; t < timeout_s / 2; t++) {
		nanosleep(&(struct timespec){ 2, 0 }, NULL);
		radio_reconcile(desired_path);
		if (g_reconciled)
			return 0;
	}
	ng_log("unlock NOT converged after %d s", timeout_s);
	return 1;
}
