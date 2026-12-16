#ifndef _QM_EL0T_H_
#define _QM_EL0T_H_
#include <linux/types.h>
#include <linux/ptrace.h>
typedef int (*QM_el0t_fn)(struct pt_regs *uregs);
int  QM_el0t_register(const char *owner, QM_el0t_fn fn);
void QM_el0t_unregister(const char *owner);
bool QM_el0t_installed(void);
#endif
