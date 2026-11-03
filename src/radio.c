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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __BIONIC__
#include <sys/system_properties.h>
#endif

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
	if (read_file(path, &buf, NULL) < 0)
		return;
	jval *j = json_parse(buf, 0);
	free(buf);
	if (!j)
		return;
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
	static int locked_hint = -1;
	if (locked_hint != 0) {
		struct stat st;
		locked_hint = (stat("/data/adb/netgate_ksu/boot-locked", &st) == 0) ? 1 : 0;
	}
	if (locked_hint)
		return;
	int want_off = !g_radio.airplane_on;
	if (want_off != g_radio.desired_airplane_off ||
	    g_radio.wifi_on != g_radio.desired_wifi ||
	    g_radio.mobile_on != g_radio.desired_mobile) {
		g_radio.desired_airplane_off = want_off;
		g_radio.desired_wifi = g_radio.wifi_on;
		g_radio.desired_mobile = g_radio.mobile_on;
	}
}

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
	FILE *mf = fopen("/proc/mounts", "r");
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
