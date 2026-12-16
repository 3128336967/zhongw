#ifndef _QM_LOG_H_
#define _QM_LOG_H_
#include <linux/printk.h>
#include <linux/types.h>
static inline __printf(1, 2) void __QM_log_sink(const char *fmt, ...)
{
}
#define QM_LOG(fmt, ...)						\
	do {								\
		if (0)							\
			__QM_log_sink(fmt, ##__VA_ARGS__);		\
	} while (0)
#undef pr_info
#undef pr_err
#undef pr_warn
#undef pr_debug
#undef pr_notice
#undef pr_cont
#undef pr_alert
#undef pr_crit
#undef pr_emerg
#define pr_info(fmt, ...)   QM_LOG(fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...)    QM_LOG(fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...)   QM_LOG(fmt, ##__VA_ARGS__)
#define pr_debug(fmt, ...)  QM_LOG(fmt, ##__VA_ARGS__)
#define pr_notice(fmt, ...) QM_LOG(fmt, ##__VA_ARGS__)
#define pr_cont(fmt, ...)   QM_LOG(fmt, ##__VA_ARGS__)
#define pr_alert(fmt, ...)  QM_LOG(fmt, ##__VA_ARGS__)
#define pr_crit(fmt, ...)   QM_LOG(fmt, ##__VA_ARGS__)
#define pr_emerg(fmt, ...)  QM_LOG(fmt, ##__VA_ARGS__)
#undef dev_info
#undef dev_err
#undef dev_warn
#undef dev_dbg
#undef dev_notice
#undef printk
#define printk(fmt, ...) QM_LOG(fmt, ##__VA_ARGS__)
#endif
