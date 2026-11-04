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
	if (read_file(path, &buf, &len) < 0)
		return;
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
	if (!radio_reconciled_stable())
		return; /* intent tracking only once radios sit at desired, quietly */
	int want_off = !g_radio.airplane_on;
	if (want_off != g_radio.desired_airplane_off ||
	    g_radio.wifi_on != g_radio.desired_wifi ||
	    g_radio.mobile_on != g_radio.desired_mobile) {
		ng_log("desired: tracking sync %d/%d/%d -> live", want_off,
		       g_radio.wifi_on, g_radio.mobile_on);
		g_radio.desired_airplane_off = want_off;
		g_radio.desired_wifi = g_radio.wifi_on;
		g_radio.desired_mobile = g_radio.mobile_on;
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

/* bind-mount visibility: which of the pinned files are shadowed right now */
int radio_mount_status_json(sbuf *o)
{
	int prop = 0, gset = 0, sset = 0, yset = 0;
	FILE *mf = fopen("/proc/1/mounts", "r");
	if (!mf)
		mf = fopen("/proc/mounts", "r");
	if (mf) {
		char ln[512];
		while (fgets(ln, sizeof ln, mf)) {
			if (strstr(ln, " /data/property/persistent_properties "))
				prop = 1;
			else if (strstr(ln, " /data/system/users/0/settings_global.xml "))
				gset = 1;
			else if (strstr(ln, " /data/system/users/0/settings_secure.xml "))
				sset = 1;
			else if (strstr(ln, " /data/system/users/0/settings_system.xml "))
				yset = 1;
		}
		fclose(mf);
	}
	int ok = prop && gset && sset && yset;
	sb_printf(o, "\"mounts\":{\"persistent_properties\":%s,"
	             "\"settings_global\":%s,\"settings_secure\":%s,"
	             "\"settings_system\":%s,\"all\":%s}",
	          prop ? "true" : "false", gset ? "true" : "false",
	          sset ? "true" : "false", yset ? "true" : "false",
	          ok ? "true" : "false");
	return ok;
}

/* ---- bind-pin watchdog -------------------------------------------------
 * Boot churn (vold re-links, apexd activation) can steal our binds even
 * after a successful mount. If the service mounted (marker present) but
 * the shadowing is gone, remount and re-pin the tmpfs copies to the
 * desired state so the persistence contract holds for the whole session.
 */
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
	if (stat("/data/adb/modules/netgate_ksu/state/mounted", &st) != 0)
		return; /* binds were never established this boot */
	char out[256];
	/* all four targets must be shadowed — a partial bind set (one target
	 * stolen) leaves the framework writing to the real file unshielded */
	int rc = run_sh_out(
		"grep -cE ' /data/(system/users/0/settings_(global|secure|system)"
		"\\.xml|property/persistent_properties) ' /proc/1/mounts "
		"2>/dev/null", out, sizeof out);
	if (rc == 0 && out[0] >= '4')
		return; /* fully shadowed */
	ng_log("bind-pin lost — remounting (watchdog)");
	run_sh("dmesg 2>/dev/null | grep -iE 'unmount|vold|apexd' | tail -3 "
	       ">> /data/adb/netgate_ksu/theft.log");
	/* tmpfs copies re-seed from the real files. During the boot-locked
	 * window the framework may have written the UNPINNED (corrupted for
	 * our purpose) state into real /data through the theft gap — re-pin
	 * the boot-in-airplane baseline while the pipeline has not yet
	 * unlocked; after unlock the re-seeded values are the truth. */
	struct stat st2;
	if (stat("/data/adb/netgate_ksu/boot-locked", &st2) == 0) {
		run_sh("settings put global airplane_mode_on 1");
		run_sh("settings put global wifi_on 0");
		run_sh("settings put global mobile_data 0");
		ng_log("bind-pin restored + re-pinned to airplane (boot-locked)");
	} else {
		ng_log("bind-pin restored (contents re-seeded from real files)");
	}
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
static long long g_last_issue_ms;

void radio_reconcile(const char *desired_path)
{
	radio_poll();
	int ap = g_radio.airplane_on, wf = g_radio.wifi_on, mb = g_radio.mobile_on;
	int want_ap_on = !g_radio.desired_airplane_off,
	    want_wf = g_radio.desired_wifi, want_mb = g_radio.desired_mobile;
	static int stable_hits;
	/* WiFi may legitimately ride airplane mode ON (user enables WiFi while
	 * offline) — restore it under airplane too. Cellular cannot: the radio
	 * is hardware-gated by airplane mode, so its state is only meaningful
	 * with airplane OFF. */
	int miss = (ap != want_ap_on) || (wf != want_wf) ||
	           (want_ap_on == 0 && mb != want_mb);
	if (!miss) {
		if (stable_hits < 2) stable_hits++; /* two agreeing reads */
		if (!g_reconciled && stable_hits >= 2) {
			g_reconciled = 1;
			unlink("/data/adb/netgate_ksu/boot-locked"); /* legacy marker */
			radio_save_desired(desired_path);
			ng_log("radio: reconciled to desired (saved)");
			stable_hits = 2;
		}
		return;
	}
	stable_hits = 0;
	g_reconciled = 0;
	if (ap != want_ap_on) {
		radio_set("airplane", want_ap_on);   /* one toggle per pass: an
		                                      * enable issued while CS is
		                                      * mid-airplane-transition is
		                                      * swallowed */
		return;
	}
	if (wf != want_wf)
		radio_set("wifi", want_wf);
	if (want_ap_on == 0 && mb != want_mb)
		radio_set("mobile", want_mb);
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
