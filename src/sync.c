/* Shadowed-settings sync.
 *
 * While the module is up, framework settings writes land on the tmpfs bind
 * copies (so a panic reboot always returns to airplane mode). But legitimate
 * user changes (wifi on/off, per-app prefs in those files) must reach the
 * REAL /data files eventually, or they are lost when the module is removed.
 *
 * sync_scan() compares each bound file's current md5 (in the init mount ns)
 * against the baseline captured at bind time; on drift it propagates the
 * copy to the real file, re-pins airplane_mode_on=1 in the real settings
 * (the boot-in-airplane guarantee survives the sync), updates the baseline,
 * and lets mount_netgate.sh re-seed the tmpfs copy from the new real file.
 */
#include "ng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define STATE_DIR   "/data/adb/modules/netgate_ksu/state"
#define MOUNT_SH    "/data/adb/modules/netgate_ksu/scripts/mount_netgate.sh"
#define RUNDIR      "/data/adb/netgate_ksu"
#define TARGETS_F   STATE_DIR "/bind_targets"
#define BASE_F      STATE_DIR "/baseline_md5"

static long long last_scan;

static int read_lines(const char *path, char lines[][512], int max)
{
	char *buf;
	size_t len;
	if (read_file(path, &buf, &len) < 0)
		return 0;
	int n = 0;
	char *save = buf;
	for (char *ln = strtok_r(buf, "\n", &save);
	     ln && n < max; ln = strtok_r(NULL, "\n", &save))
		snprintf(lines[n++], 512, "%s", ln);
	free(buf);
	return n;
}

static int sync_one(const char *path, const char *base_md5, const char *tag,
                    int is_global)
{
	char out[512];
	char cmd[1600];
	/* Content-based drift, run in the init mount ns. The framework authors
	 * both the shadow copy and SettingsProvider's <file>.new/.tmp sidecar
	 * (its rename over our bind mount point fails EBUSY, stranding the
	 * change there). Drift = any candidate whose first-32-char md5 differs
	 * from the bind-time baseline. Propagate the last such candidate into
	 * the REAL file in place (cat > keeps inode+label), re-pin the
	 * boot-airplane byte, echo the new hash. md5sum hash is always [0:32],
	 * so cut -c1-32 avoids field-delimiter quoting entirely. */
	const char *script =
		 "p=$1; b=$2; g=$3; d=$(dirname $p); n=$(basename $p); src=; "
		"for c in \"$d/$n.new\" \"$d/$n.tmp\" \"$p\"; do "
		"[ -f \"$c\" ] || continue; "
		"ch=$(md5sum \"$c\" | cut -c1-32); "
		"[ \"$ch\" = \"$b\" ] || src=\"$c\"; done; "
		"[ -z \"$src\" ] && exit 77; "
		"mkdir -p " RUNDIR "; cp \"$src\" " RUNDIR "/stage_$4; "
		"umount \"$p\" 2>/dev/null; "
		"cat " RUNDIR "/stage_$4 > \"$p\" || exit 1; "
	"case \"$p\" in *persistent_properties) "
	"/data/adb/ksu/bin/resetprop -p persist.radio.airplane_mode_on true "
	"2>/dev/null;; esac; "
		"if [ \"$g\" = 1 ]; then for kv in \"airplane_mode_on 1\" "
		"\"wifi_on 0\" \"mobile_data 0\"; do set -- $kv; "
		"O=$(grep -abo \"$1\" \"$p\" | head -1 | cut -d: -f1); "
		"[ -n \"$O\" ] && printf \"$2\" | dd of=\"$p\" "
		"bs=1 seek=$((O+${#1}+4)) count=1 conv=notrunc 2>/dev/null; done; fi; "
		"md5sum \"$p\" | cut -c1-32";
	snprintf(cmd, sizeof cmd,
	         "nsenter -t 1 -m -- sh -c '%s' sh '%s' '%s' '%d' '%s'",
	         script, path, base_md5, is_global, tag);
	int rc = run_sh_out(cmd, out, sizeof out);
	if (rc != 0 || strspn(out, "0123456789abcdef") < 32) {
		if (rc != 77) { out[80] = 0; ng_log("sync: %s rc=%d out=[%s]", tag, rc, out); }
		return 0;
	}
	char newbase[40];
	snprintf(newbase, sizeof newbase, "%s", out);

	char lines[8][512];
	int n = read_lines(BASE_F, lines, 8);
	sbuf o;
	sb_init(&o);
	int done = 0;
	for (int i = 0; i < n; i++) {
		char *sp = strchr(lines[i], ' ');
		while (sp && *sp == ' ')
			sp++;
		if (sp && !strcmp(sp, path))
			sb_printf(&o, "%s %s\n", newbase, path), done = 1;
		else
			sb_printf(&o, "%s\n", lines[i]);
	}
	if (!done)
		sb_printf(&o, "%s %s\n", newbase, path);
	write_file_atomic(BASE_F, o.b, o.len);
	sb_free(&o);

	run_sh("NG_SINGLE_OK=1 MODDIR=/data/adb/modules/netgate_ksu sh " MOUNT_SH
	       " >/dev/null 2>&1");
	ng_log("sync: propagated %s", tag);
	return 1;
}

static int sync_run(const char *why)
{
	char tg[8][512], bs[8][512];
	int nt = read_lines(TARGETS_F, tg, 8);
	int nb = read_lines(BASE_F, bs, 8);
	int prop = 0;
	for (int i = 0; i < nt; i++) {
		char base[40] = "";
		for (int k = 0; k < nb; k++) {
			char *sp = strchr(bs[k], ' ');
			while (sp && *sp == ' ')
				sp++;
			if (sp && !strcmp(sp, tg[i])) {
				memcpy(base, bs[k], 32);
				break;
			}
		}
		if (!base[0])
			continue; /* no baseline for this target */
		const char *tag = strrchr(tg[i], '/');
		int is_global = strstr(tg[i], "settings_global.xml") != NULL;
		int rc = sync_one(tg[i], base, tag ? tag + 1 : tg[i], is_global);
		if (rc > 0)
			prop++;
	}
	if (prop)
		ng_log("sync: %d file(s) propagated to real /data (%s)", prop, why);
	return prop;
}

void sync_scan(void)
{
	long long now = now_ms();
	if (now - last_scan < 15000)
		return;
	last_scan = now;
	sync_run("auto");
}

int sync_now(void)
{
	last_scan = now_ms();
	return sync_run("manual");
}
