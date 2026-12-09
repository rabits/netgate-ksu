/* stubs.c — radio/ABX pieces the host tests never exercise */
#include "ng.h"

void radio_poll(void) {}
void radio_get(radio_state *st) { (void)st; }
void radio_mark_desired(const char *what, int on) { (void)what; (void)on; }
void radio_json(sbuf *o) { sb_puts(o, "\"radio\":{}"); }
int  radio_set(const char *what, int on) { (void)what; (void)on; return -1; }
void radio_save_desired(const char *path) { (void)path; }
void radio_load_desired(const char *path) { (void)path; }
int  radio_mount_status_json(sbuf *o) { sb_puts(o, "\"mounts\":{}"); return 0; }
void radio_bind_watch(void) {}
int  radio_unlock_run(int timeout_s, const char *p) { (void)timeout_s; (void)p; return -1; }
void radio_reconcile(const char *p) { (void)p; }
void radio_redrive(void) {}
