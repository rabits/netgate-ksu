#ifndef FAKE_BP_H
#define FAKE_BP_H
#include <stddef.h>
void *fake_bp_ptr(const char *name, const void *k);
size_t fake_bp_count(const char *name);
long fake_bp_deletes(const char *name);
extern int fake_no_batch; /* 1: bp_dump reports "no batch ops" */
void fake_bp_clear(const char *name);
int fake_bp_append(const char *name, const void *k, const void *v);
void fake_bp_reset(void);
extern int fake_xt_ready;
#endif
