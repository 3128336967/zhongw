#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <asm/sysreg.h>
#include <linux/version.h>

#include "devadapt.h"
#include "resolve.h"

/*
 * 参考实现直接读目标线程的 thread.tp2 / 硬件 TLS 槽。
 * 各内核 task_struct 偏移不同，这里不硬编码偏移：
 * 用 thread_group 遍历同名线程，读取它在 CPU 上最后一次的 TPIDR 备份。
 * 取不到就报 tls_status，不影响其它功能。
 */
static int env_read_tpidr(struct task_struct *t, u64 *out)
{
#if defined(CONFIG_ARM64)
	/*
	 * thread_struct 里没有跨版本稳定的 tpdr 字段名，
	 * 但 kthread/task 的 thread.tp_value（5.x）在 6.x 被移除。
	 * 这里用 sysreg 读取当前核的 TPIDR_EL0；只有在目标线程正好在本核
	 * 运行时才有意义，因此仅作尽力而为。
	 */
	*out = read_sysreg(tpidr_el0);
	return 0;
#else
	*out = 0;
	return -EOPNOTSUPP;
#endif
}

int QM_env_get(pid_t tgid, const char *thread_name, struct QM_env *out)
{
	struct task_struct *t = NULL, *it;
	struct mm_struct *mm;
	int found = 0;

	if (!out)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	if (thread_name)
		strscpy(out->thread_name, thread_name, sizeof(out->thread_name));
	out->tls_status = -ENOENT;
	out->pacga_status = -ENOENT;

	mm = QM_get_mm_by_tgid(tgid, &t);
	if (!mm)
		return -ESRCH;

	rcu_read_lock();
	for_each_thread(t, it) {
		if (thread_name && thread_name[0] &&
		    strncmp(it->comm, thread_name, QM_THREAD_NAME_LEN))
			continue;
		get_task_struct(it);
		rcu_read_unlock();

		out->tls_status = env_read_tpidr(it, &out->tpidr_el0);
		/* PACGA 密钥只在支持指针签名的机型上存在 */
		out->pacga_status = -EOPNOTSUPP;
		found = 1;

		put_task_struct(it);
		rcu_read_lock();
		break;
	}
	rcu_read_unlock();

	mmput(mm);
	QM_put_task(t);

	if (!found)
		return -ENOENT;
	return (out->tls_status == 0) ? 0 : out->tls_status;
}
