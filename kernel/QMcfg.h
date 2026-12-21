#ifndef _WINCFG_H_
#define _WINCFG_H_
#include <linux/types.h>
int  QMcfg_init(void);
void QMcfg_exit(void);
void QMcfg_bind_pid(pid_t tgid);
void QMcfg_forget_pid(pid_t tgid);
bool QMcfg_hide_driver_on(void);
void QMcfg_set_hide_mask(unsigned int mask);
unsigned int QMcfg_get_hide_mask(void);
#endif
