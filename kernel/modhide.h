#ifndef _QM_MODHIDE_H_
#define _QM_MODHIDE_H_
#define QM_MODHIDE_OFF    0
#define QM_MODHIDE_LIST   1
#define QM_MODHIDE_FULL   2
int  QM_modhide_watch_rmmod(void);
int  QM_modhide_init(void);
int  QM_modhide_restore(void);
int  QM_modhide_try_restore(void);   /* kprobe/原子上下文：拿不到锁返回 -EBUSY */
int  QM_modhide_list_hidden(void);   /* 1 = 仍在 modules 链表之外 */
int  QM_modhide_state(void);
void QM_modhide_exit(void);
#endif
