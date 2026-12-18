#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/mm.h>
#include <linux/version.h>

#include "resolve.h"
#include "sym.h"

unsigned long QM_resolve_sym(const char *name)
{
	unsigned long a;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	struct kprobe kp;
#endif

	if (!name || !name[0])
		return 0;

	/* 1) kallsyms（已导出则最快） */
	a = QM_kallsyms_lookup_name(name);
	if (a)
		return a;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	/* 2) 一次性 kprobe：能拿到未被 kallsyms 暴露的内部符号 */
	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	if (register_kprobe(&kp) == 0) {
		a = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
		if (a)
			return a;
	}
#endif
	return 0;
}

unsigned long QM_resolve_sym_each(const char *const *names, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		unsigned long a = QM_resolve_sym(names[i]);

		if (a)
			return a;
	}
	return 0;
}

int QM_module_base_by_name(const char *name, unsigned long *base,
			     unsigned long *size)
{
	if (!name)
		return -EINVAL;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	/*
	 * 6.6 起（含 Android 分支）struct module 改用 mem[] 布局，没有 core_layout，
	 * 这里直接返回不支持；调用方应改用进程侧扫描。
	 */
	return -EOPNOTSUPP;
#else
	struct module *(*find_module_fn)(const char *name);
	struct module *m;

	/*
	 * find_module 不是 GKI 导出符号，直接调用会让整个 QM.ko 无法加载。
	 * 这里按名字运行时解析；解析不到就按“不支持”处理。
	 */
	find_module_fn = (struct module *(*)(const char *))
			QM_resolve_sym("find_module");
	if (!find_module_fn)
		return -EOPNOTSUPP;
	m = find_module_fn(name);

	if (!m)
		return -ENOENT;
	if (base)
		*base = (unsigned long)m->core_layout.base;
	if (size)
		*size = (unsigned long)m->core_layout.size;
	return 0;
#endif
}

struct mm_struct *QM_get_mm_by_tgid(pid_t tgid, struct task_struct **task_out)
{
	struct task_struct *t;
	struct mm_struct *mm;

	rcu_read_lock();
	t = QM_find_task_by_vpid(tgid);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();

	if (!t)
		return NULL;

	mm = get_task_mm(t);
	if (task_out)
		*task_out = t;
	else
		put_task_struct(t);
	return mm;
}

void QM_put_task(struct task_struct *t)
{
	if (t)
		put_task_struct(t);
}
