#ifndef FAKE_BP_H
#define FAKE_BP_H
#include <stddef.h>
void *fake_bp_ptr(const char *name, const void *k);
size_t fake_bp_count(const char *name);
long fake_bp_deletes(const char *name);
void fake_bp_reset(void);
extern int fake_xt_ready;
#endif
