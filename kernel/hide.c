#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <generated/uapi/linux/version.h>
#include <linux/version.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fcntl.h>
#include <uapi/linux/resource.h>
#include <linux/cgroup.h>
#include <linux/kernfs.h>
#include <linux/seq_file.h>
#include <uapi/linux/android/binder.h>
#include <linux/ioctl.h>

#ifndef PIDFD_NONBLOCK
#define PIDFD_NONBLOCK O_NONBLOCK
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0) && !defined(PIDFD_THREAD)
#define PIDFD_THREAD O_EXCL
#endif
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/limits.h>
#include <linux/pid.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/posix-timers.h>
#include <asm/ptrace.h>
#include "process.h"
#include "compat.h"
#include "sym.h"
#include "resolve.h"

/*
 * kern_path 在 GKI 5.4~6.12 中被 VFS 内部命名空间保护；hide_file 需要它
 * 解析父目录。6.18 去掉了该命名空间，且 MODULE_IMPORT_NS 的宏签名也变了。
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
#define MAX_HIDDEN_FILES 16
#define MAX_HIDDEN_PIDS  64

/*
 * kern_path/path_put 在部分 GKI 6.1 树上没有导出，直接引用会让整个模块
 * 在 init_module 时因 Unknown symbol 失败。这里改为运行时解析内核符号。
 */
typedef typeof(kern_path) *qm_hide_kern_path_t;
typedef typeof(path_put) *qm_hide_path_put_t;
static qm_hide_kern_path_t qm_hide_kern_path;
static qm_hide_path_put_t qm_hide_path_put;

static int qm_hide_resolve_path(void)
{
	if (!qm_hide_kern_path)
		qm_hide_kern_path =
			(qm_hide_kern_path_t)QM_resolve_sym("kern_path");
	if (!qm_hide_path_put)
		qm_hide_path_put =
			(qm_hide_path_put_t)QM_resolve_sym("path_put");
	if (!qm_hide_kern_path || !qm_hide_path_put)
		return -ENOENT;
	return 0;
}
static char  hidden_files[MAX_HIDDEN_FILES][NAME_MAX];
static struct dentry *hidden_file_dirs[MAX_HIDDEN_FILES];
static u8    hidden_file_modes[MAX_HIDDEN_FILES];
static int   hidden_file_count = 0;
static pid_t hidden_pids[MAX_HIDDEN_PIDS];
static int   hidden_pid_count = 0;
static const char dot_name[] = ".";
#define HIDE_FILE_ALL       0
#define HIDE_FILE_UNTRUSTED 1
static bool hide_caller_untrusted(void)
{
	return __kuid_val(current_euid()) >= 10000;
}
static bool hide_enable = true;
module_param_named(hide_enable, hide_enable, bool, 0644);
MODULE_PARM_DESC(hide_enable, "1=启用文件/进程隐藏(默认), 0=只登记不挂探针");
static int hide_mode = 2;
module_param_named(hide_mode, hide_mode, int, 0644);
MODULE_PARM_DESC(hide_mode,
	"0=off 1=filldir 文件隐藏 2=getdents64 文件隐藏(默认); PID 隐藏走 /proc 定向过滤");
#define HIDE_MAX_PROBES 3
static struct kprobe kp_filldir[HIDE_MAX_PROBES];
static int kp_filldir_n;
static struct kprobe kp_proc_lookup;
static int kp_proc_lookup_reg;
static int hide_gd_n;
u64 g_QM_hide_hits;
u64 g_QM_hide_calls;
u64 g_QM_hide_entry;
int g_QM_hide_probes;
static int g_pid_probe_count;
static int filldir64_pre_handler(struct kprobe *p, struct pt_regs *regs);
static int hide_gd_install(void);
static int hide_lookup_install(void);
static int ensure_registered(void)
{
	static const char *const cands[] = { "filldir64", "filldir",
					     "compat_filldir" };
	int ret = -ENOENT;
	int i;
	if (!READ_ONCE(hide_enable))
		return 0;
	if (READ_ONCE(hide_mode) <= 0)
		return 0;
	if (READ_ONCE(hide_mode) == 2) {
		ret = hide_gd_install();
		i = hide_lookup_install();
		g_QM_hide_probes = hide_gd_n + kp_filldir_n +
				   kp_proc_lookup_reg + g_pid_probe_count;
		return ret ? ret : i;
	}
	ret = kp_filldir_n ? 0 : -ENOENT;
	for (i = 0; i < (int)ARRAY_SIZE(cands) && !kp_filldir_n; i++)
	{
		struct kprobe *kp;
		if (kp_filldir_n >= HIDE_MAX_PROBES)
			break;
		kp = &kp_filldir[kp_filldir_n];
		memset(kp, 0, sizeof(*kp));
		kp->symbol_name = cands[i];
		kp->pre_handler = filldir64_pre_handler;
		if (QM_register_kprobe(kp) == 0)
		{
			pr_info("[QM-hide] kprobe 挂在 %s addr=%px\n",
				cands[i], kp->addr);
			kp_filldir_n++;
			ret = 0;
		}
		else
		{
			pr_info("[QM-hide] kprobe 挂 %s 失败\n", cands[i]);
			memset(kp, 0, sizeof(*kp));
		}
	}
	i = hide_lookup_install();
	g_QM_hide_probes = hide_gd_n + kp_filldir_n +
			   kp_proc_lookup_reg + g_pid_probe_count;
	return ret ? ret : i;
}
static bool name_is_hidden_file(const char *name, int namlen,
				const struct dentry *dir, bool check_dir)
{
	int i;
	for (i = 0; i < hidden_file_count; i++)
	{
		if (namlen == (int)strlen(hidden_files[i]) &&
		    strncmp(name, hidden_files[i], namlen) == 0) {
			if (hidden_file_modes[i] == HIDE_FILE_UNTRUSTED &&
			    !hide_caller_untrusted())
				continue;
			if (!check_dir)
				return true;
			if (!hidden_file_dirs[i])
				return true;	/* 解析不到父目录时退回按文件名 */
			if (dir && hidden_file_dirs[i] == dir)
				return true;
		}
	}
	return false;
}

static bool pid_is_hidden(pid_t pid)
{
	int i;

	if (pid <= 0)
		return false;
	for (i = 0; i < READ_ONCE(hidden_pid_count); i++)
		if (READ_ONCE(hidden_pids[i]) == pid)
			return true;
	return false;
}

/* 按线程 PID 反查所属线程组，隐藏表保存的是 TGID。 */
static bool hide_pid_matches(pid_t pid)
{
	struct task_struct *t;
	bool hidden = false;

	if (pid <= 0)
		return false;
	rcu_read_lock();
	t = QM_find_task_by_vpid(pid);
	if (t)
		hidden = pid_is_hidden(READ_ONCE(t->tgid));
	rcu_read_unlock();
	return hidden;
}

static bool parse_pid_name(const char *name, int namlen, pid_t *out)
{
	pid_t v = 0;
	int i;

	if (namlen <= 0 || namlen > 10)
		return false;
	for (i = 0; i < namlen; i++) {
		int d;

		if (name[i] < '0' || name[i] > '9')
			return false;
		d = name[i] - '0';
		if (v > (INT_MAX - d) / 10)
			return false;
		v = v * 10 + d;
	}
	*out = v;
	return true;
}

static bool name_is_hidden_pid(const char *name, int namlen)
{
	pid_t v;

	return parse_pid_name(name, namlen, &v) && pid_is_hidden(v);
}

/* lookup/revalidate 可能拿到线程 TID，按线程组判断。 */
static bool name_is_hidden_task(const char *name, int namlen)
{
	pid_t v;

	return parse_pid_name(name, namlen, &v) && hide_pid_matches(v);
}
static int filldir64_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *name;
	int namlen;
	(void)p;
#if defined(CONFIG_ARM64)
	name   = (const char *)regs->regs[1];
	namlen = (int)regs->regs[2];
#elif defined(CONFIG_X86_64)
	name   = (const char *)regs->rsi;
	namlen = (int)regs->rdx;
#else
	return 0;
#endif
	g_QM_hide_calls++;
	if (!name || namlen <= 0 || namlen >= NAME_MAX)
		return 0;
	if (name_is_hidden_file(name, namlen, NULL, false))
	{
		g_QM_hide_hits++;
		regs->regs[1] = (unsigned long)dot_name;
		regs->regs[2] = 1;
#if defined(CONFIG_X86_64)
		regs->rsi = (unsigned long)dot_name;
		regs->rdx = 1;
#endif
	}
	return 0;
}

/*
 * 文件隐藏目前只影响 readdir；PUBGM 会直接 open/access 已知的
 * /proc/oplus_*、/proc/inte_* 等路径。proc 文件的 lookup 命中时直接
 * 返回 -ENOENT，使 readdir 之外的直接访问也隐藏。
 */
static int proc_lookup_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const struct dentry *dentry;

	(void)p;
#if defined(CONFIG_ARM64)
	dentry = (const struct dentry *)regs->regs[1];
#elif defined(CONFIG_X86_64)
	dentry = (const struct dentry *)regs->rsi;
#else
	return 0;
#endif
	if (!dentry || !name_is_hidden_file(dentry->d_name.name,
					    dentry->d_name.len,
					    dentry->d_parent, true))
		return 0;
	g_QM_hide_hits++;
#if defined(CONFIG_ARM64)
	regs->regs[0] = (unsigned long)ERR_PTR(-ENOENT);
	regs->pc = regs->regs[30];
#elif defined(CONFIG_X86_64)
	{
		unsigned long ra = *(unsigned long *)regs->sp;

		regs->sp += sizeof(unsigned long);
		regs->ip = ra;
	}
	regs->ax = (unsigned long)ERR_PTR(-ENOENT);
#endif
	return 1;
}

static int hide_lookup_install(void)
{
	int ret;

	if (kp_proc_lookup_reg)
		return 0;
	memset(&kp_proc_lookup, 0, sizeof(kp_proc_lookup));
	kp_proc_lookup.symbol_name = "proc_lookup";
	kp_proc_lookup.pre_handler = proc_lookup_pre_handler;
	ret = QM_register_kprobe(&kp_proc_lookup);
	if (ret == 0) {
		kp_proc_lookup_reg = 1;
		pr_info("[QM-hide] kprobe 挂在 proc_lookup addr=%px\n",
			kp_proc_lookup.addr);
		return 0;
	}
	pr_info("[QM-hide] kprobe 挂 proc_lookup 失败 %d\n", ret);
	memset(&kp_proc_lookup, 0, sizeof(kp_proc_lookup));
	return ret;
}

struct hide_gd_args {
	void __user *buf;
	unsigned int count;
	int fd;
	struct file *file;
};
#define HIDE_GD_MAX 3
static struct kretprobe hide_gd_krp[HIDE_GD_MAX];
static bool hide_kernel_ptr(const void *p)
{
	return (unsigned long)p >= 0xffff000000000000UL;
}

/* 系统调用 wrapper（__arm64_sys_getdents64）: regs[0] 是 pt_regs 指针 */
static int hide_gd_entry_ptregs(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct hide_gd_args *a = (void *)ri->data;
	struct pt_regs *uregs;

	a->buf = NULL;
	a->count = 0;
	a->fd = -1;
	a->file = NULL;
	g_QM_hide_entry++;
	uregs = (struct pt_regs *)regs->regs[0];
	if (!uregs || !hide_kernel_ptr(uregs))
		return 1;
	a->buf = (void __user *)uregs->regs[1];
	a->count = (unsigned int)uregs->regs[2];
	a->fd = (int)uregs->regs[0];
	if (READ_ONCE(hidden_file_count) && a->fd >= 0)
		a->file = fget((unsigned int)a->fd);
	return 0;
}

/* 内核内部实现（ksys_getdents64）: fd, buf, count 直接放在 regs[0..2] */
static int hide_gd_entry_direct(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct hide_gd_args *a = (void *)ri->data;

	a->buf = NULL;
	a->count = 0;
	a->fd = -1;
	a->file = NULL;
	g_QM_hide_entry++;
	a->buf = (void __user *)regs->regs[1];
	a->count = (unsigned int)regs->regs[2];
	a->fd = (int)regs->regs[0];
	if (READ_ONCE(hidden_file_count) && a->fd >= 0)
		a->file = fget((unsigned int)a->fd);
	return 0;
}
static int hide_gd_validate(void __user *buf, long n, bool *valid,
			    const struct dentry *dir)
{
	unsigned long pos = 0;
	int hidden = 0;
	*valid = false;
	while (pos + 19 <= (unsigned long)n) {
		u8 hdr[19];
		u16 reclen;
		int namlen;
		char name[NAME_MAX + 1];
		if (QM_copy_from_user_nofault(hdr,
				(const u8 __user *)buf + pos, sizeof(hdr)))
			return 0;
		reclen = *(u16 *)(hdr + 16);
		if (reclen < 20 || (reclen & 7) ||
		    pos + reclen > (unsigned long)n)
			return 0;
		namlen = (int)reclen - 19;
		if (namlen <= 0 || namlen > NAME_MAX)
			return 0;
		if (QM_copy_from_user_nofault(name,
				(const u8 __user *)buf + pos + 19, namlen))
			return 0;
		if (name[namlen - 1] != '\0')
			return 0;
		if (name_is_hidden_file(name, namlen - 1, dir, true))
			hidden++;
		pos += reclen;
	}
	if (pos != (unsigned long)n)
		return 0;
	*valid = true;
	return hidden;
}
static int hide_gd_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct hide_gd_args *a = (void *)ri->data;
	long n = (long)regs_return_value(regs);
	struct file *file = a->file;
	const struct dentry *dir = NULL;
	unsigned long rpos = 0, wpos = 0;
	bool valid = false;
	int hidden;
	a->file = NULL;
	g_QM_hide_calls++;
	if (file && file->f_path.dentry)
		dir = file->f_path.dentry;
	if (n <= 0 || !a->buf)
		goto out;
	if (!READ_ONCE(hidden_file_count))
		goto out;
	if (current->tgid <= 1)
		goto out;
	hidden = hide_gd_validate(a->buf, n, &valid, dir);
	if (!valid || hidden == 0)
		goto out;
	while (rpos + 19 <= (unsigned long)n) {
		u8 hdr[19];
		u16 reclen;
		int namlen;
		char name[NAME_MAX + 1];
		if (QM_copy_from_user_nofault(hdr,
				(const u8 __user *)a->buf + rpos, sizeof(hdr)))
			goto out;
		reclen = *(u16 *)(hdr + 16);
		namlen = (int)reclen - 19;
		if (QM_copy_from_user_nofault(name,
				(const u8 __user *)a->buf + rpos + 19, namlen))
			goto out;
		if (name_is_hidden_file(name, namlen - 1, dir, true)) {
			g_QM_hide_hits++;
			rpos += reclen;
			continue;
		}
		if (wpos != rpos) {
			if (QM_copy_to_user_nofault((u8 __user *)a->buf + wpos,
					hdr, sizeof(hdr)) ||
			    QM_copy_to_user_nofault((u8 __user *)a->buf + wpos + 19,
					name, namlen))
				break;
		}
		wpos += reclen;
		rpos += reclen;
	}
	kh_regs_set_return_value(regs, wpos);
out:
	if (file)
		fput(file);
	return 0;
}
static const struct {
	const char *name;
	int (*entry)(struct kretprobe_instance *, struct pt_regs *);
} hide_gd_probes[] = {
	{ "__arm64_sys_getdents64", hide_gd_entry_ptregs },
	{ "ksys_getdents64", hide_gd_entry_direct },
};
static int hide_gd_install(void)
{
	int i;
	if (hide_gd_n)
		return 0;
	for (i = 0; i < (int)ARRAY_SIZE(hide_gd_probes); i++) {
		struct kretprobe *krp;
		int ret;
		if (hide_gd_n >= HIDE_GD_MAX)
			break;
		krp = &hide_gd_krp[hide_gd_n];
		memset(krp, 0, sizeof(*krp));
		krp->kp.symbol_name = hide_gd_probes[i].name;
		krp->entry_handler = hide_gd_probes[i].entry;
		krp->handler = hide_gd_ret;
		krp->data_size = sizeof(struct hide_gd_args);
		krp->maxactive = 32;
		ret = QM_register_kretprobe(krp);
		if (ret == 0) {
			pr_info("[QM-hide] kretprobe 挂在 %s\n",
				hide_gd_probes[i].name);
			hide_gd_n++;
			break;
		} else {
			pr_info("[QM-hide] kretprobe 挂 %s 失败 %d\n",
				hide_gd_probes[i].name, ret);
			krp->kp.addr = NULL;
		}
	}
	g_QM_hide_probes = hide_gd_n + kp_filldir_n + kp_proc_lookup_reg +
			   g_pid_probe_count;
	return hide_gd_n ? 0 : -ENOENT;
}

/*
 * /proc/<pid> 定向隐藏。proc_pid_readdir 的 dir_context 是调用方传进来
 * 的栈对象，这里只在本次调用期间替换它的 actor，按 PID 名过滤；原函数
 * 的 next_tgid/hidepid/dentry 创建和目录位置逻辑完全保留。
 */
struct hide_task_dir_context {
	struct dir_context ctx;
	struct dir_context *original_ctx;
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
__attribute__((no_sanitize("cfi", "kcfi")))
static bool qm_pid_dir_actor(struct dir_context *ctx, const char *name,
			     int namlen, loff_t offset, u64 ino,
			     unsigned int d_type)
#else
__attribute__((no_sanitize("cfi", "kcfi")))
static int qm_pid_dir_actor(struct dir_context *ctx, const char *name,
			    int namlen, loff_t offset, u64 ino,
			    unsigned int d_type)
#endif
{
	struct hide_task_dir_context *hc =
		container_of(ctx, struct hide_task_dir_context, ctx);
	struct dir_context *orig = hc->original_ctx;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	bool ret;
#else
	int ret;
#endif

	if (!orig)
		return 0;
	if (name_is_hidden_pid(name, namlen)) {
		g_QM_hide_hits++;
		return 0;
	}
	g_QM_hide_calls++;
	orig->pos = ctx->pos;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	orig->count = ctx->count;
#endif
	ret = orig->actor(orig, name, namlen, offset, ino, d_type);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	ctx->count = orig->count;
#endif
	return ret;
}

static int qm_pid_readdir_entry(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct hide_task_dir_context *hc =
		(struct hide_task_dir_context *)ri->data;
	struct dir_context *ctx;

	hc->original_ctx = NULL;
	if (!READ_ONCE(hidden_pid_count))
		return 1;
#if defined(CONFIG_ARM64)
	ctx = (struct dir_context *)regs->regs[1];
#elif defined(CONFIG_X86_64)
	ctx = (struct dir_context *)regs->si;
#else
	return 1;
#endif
	if (!ctx)
		return 1;
	hc->ctx = *ctx;
	hc->original_ctx = ctx;
	hc->ctx.actor = qm_pid_dir_actor;
#if defined(CONFIG_ARM64)
	regs->regs[1] = (unsigned long)&hc->ctx;
#elif defined(CONFIG_X86_64)
	regs->si = (unsigned long)&hc->ctx;
#endif
	g_QM_hide_entry++;
	return 0;
}

static int qm_pid_readdir_ret(struct kretprobe_instance *ri,
			      struct pt_regs *regs)
{
	struct hide_task_dir_context *hc =
		(struct hide_task_dir_context *)ri->data;

	(void)regs;
	if (!hc->original_ctx)
		return 0;
	hc->original_ctx->pos = hc->ctx.pos;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	hc->original_ctx->count = hc->ctx.count;
#endif
	return 0;
}

static int qm_pid_lookup_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct dentry *dentry;

	(void)p;
#if defined(CONFIG_ARM64)
	dentry = (const struct dentry *)regs->regs[0];
#elif defined(CONFIG_X86_64)
	dentry = (const struct dentry *)regs->di;
#else
	return 0;
#endif
	if (!dentry || !name_is_hidden_task(dentry->d_name.name,
					    dentry->d_name.len))
		return 0;
	g_QM_hide_hits++;
#if defined(CONFIG_ARM64)
	regs->regs[0] = (unsigned long)ERR_PTR(-ENOENT);
	regs->pc = regs->regs[30];   /* 跳过整个 proc_pid_lookup，返回到调用者 */
#elif defined(CONFIG_X86_64)
	{
		unsigned long ra = *(unsigned long *)regs->sp;

		regs->sp += sizeof(unsigned long);
		regs->ip = ra;
	}
	regs->ax = (unsigned long)ERR_PTR(-ENOENT);
#endif
	return 1;
}

static int qm_pid_revalidate_pre(struct kprobe *p, struct pt_regs *regs)
{
	bool legacy = __builtin_types_compatible_p(
		typeof(((struct dentry_operations *)0)->d_revalidate),
		int (*)(struct dentry *, unsigned int));
	const struct dentry *dentry;

	(void)p;
#if defined(CONFIG_ARM64)
	dentry = (const struct dentry *)regs->regs[legacy ? 0 : 2];
#elif defined(CONFIG_X86_64)
	dentry = (const struct dentry *)(legacy ? regs->di : regs->dx);
#else
	return 0;
#endif
	if (!dentry || !name_is_hidden_task(dentry->d_name.name,
					    dentry->d_name.len))
		return 0;
	g_QM_hide_hits++;
#if defined(CONFIG_ARM64)
	regs->regs[0] = 0;
	regs->pc = regs->regs[30];
#elif defined(CONFIG_X86_64)
	{
		unsigned long ra = *(unsigned long *)regs->sp;

		regs->sp += sizeof(unsigned long);
		regs->ip = ra;
	}
	regs->ax = 0;
#endif
	return 1;
}

#if defined(CONFIG_ARM64)
static struct pt_regs *qm_wrap_regs(struct pt_regs *regs)
{
	return (struct pt_regs *)(uintptr_t)regs->regs[0];
}

static int qm_skip_syscall(struct pt_regs *regs, long ret)
{
	regs->regs[0] = (unsigned long)ret;
	regs->pc = regs->regs[30];
	return 1;
}

static bool qm_pid_clock_hidden(int clock_id)
{
	unsigned int type = (unsigned int)clock_id & 3U;

	if (((unsigned int)clock_id & 4U) || type > 2U)
		return false;
	return hide_pid_matches((pid_t)~(clock_id >> 3));
}

static int qm_pidfd_open_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sys = qm_wrap_regs(regs);
	unsigned long allowed = PIDFD_NONBLOCK;

	(void)p;
	if (!sys)
		return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	allowed |= PIDFD_THREAD;
#endif
	if (sys->regs[1] & ~allowed)
		return 0;
	if (!hide_pid_matches((pid_t)sys->regs[0]))
		return 0;
	g_QM_hide_hits++;
	return qm_skip_syscall(regs, -ESRCH);
}

static int qm_getpriority_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sys = qm_wrap_regs(regs);

	(void)p;
	if (!sys || sys->regs[0] != PRIO_PROCESS)
		return 0;
	if (!hide_pid_matches((pid_t)sys->regs[1]))
		return 0;
	g_QM_hide_hits++;
	return qm_skip_syscall(regs, -ESRCH);
}

static int qm_clock_gettime_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sys = qm_wrap_regs(regs);

	(void)p;
	if (!sys || !qm_pid_clock_hidden((int)sys->regs[0]))
		return 0;
	g_QM_hide_hits++;
	return qm_skip_syscall(regs, -EINVAL);
}

/* timer_create 走同一套编码 PID 的 CPU clockid 路径。 */
static int qm_posix_cpu_timer_create_pre(struct kprobe *p,
					 struct pt_regs *regs)
{
	struct k_itimer *timer = (struct k_itimer *)regs->regs[0];

	(void)p;
	if (!timer || !qm_pid_clock_hidden(timer->it_clock))
		return 0;
	g_QM_hide_hits++;
	regs->regs[0] = (unsigned long)-EINVAL;
	regs->pc = regs->regs[30];
	return 1;
}

static int qm_cgroup_seqfile_show_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *seq = (struct seq_file *)regs->regs[0];
	void *arg = (void *)regs->regs[1];
	const struct cftype *cft;
	const char *name;
	bool hidden = false;

	(void)p;
	if (!seq || !arg)
		return 0;
	cft = seq_cft(seq);
	if (!cft)
		return 0;
	name = cft->name;
	if (strcmp(name, "cgroup.procs") && strcmp(name, "tasks") &&
	    strcmp(name, "cgroup.threads"))
		return 0;
	if (!cft->seq_stop)
		hidden = pid_is_hidden(
			READ_ONCE(((struct task_struct *)arg)->tgid));
	else if (!strcmp(name, "cgroup.procs"))
		hidden = pid_is_hidden(*(pid_t *)arg);
	else
		hidden = hide_pid_matches(*(pid_t *)arg);
	if (!hidden)
		return 0;
	g_QM_hide_hits++;
	regs->regs[0] = 0;
	regs->pc = regs->regs[30];
	return 1;
}

static int qm_binder_ioctl_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned int cmd = (unsigned int)regs->regs[1];
	struct binder_frozen_status_info info;

	(void)p;
	if (cmd != BINDER_GET_FROZEN_INFO ||
	    _IOC_SIZE(cmd) != sizeof(info))
		return 0;
	if (QM_copy_from_user_nofault(&info,
			(const void __user *)regs->regs[2], sizeof(info)))
		return 0;
	if (!hide_pid_matches((pid_t)info.pid))
		return 0;
	g_QM_hide_hits++;
	regs->regs[0] = (unsigned long)-EINVAL;
	regs->pc = regs->regs[30];
	return 1;
}

static bool qm_f_owner_hidden(struct file *file, enum pid_type *pid_type)
{
	struct fown_struct *f_owner;
	bool hidden = false;

	if (!file)
		return false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	f_owner = file_f_owner(file);
#else
	f_owner = &file->f_owner;
#endif
	if (!f_owner)
		return false;
	{
		unsigned long flags;

		read_lock_irqsave(&f_owner->lock, flags);
		*pid_type = f_owner->pid_type;
		if (*pid_type == PIDTYPE_TGID || *pid_type == PIDTYPE_PID) {
			struct task_struct *task;

			rcu_read_lock();
			task = pid_task(f_owner->pid, *pid_type);
			if (task)
				hidden = pid_is_hidden(
					READ_ONCE(task->tgid));
			rcu_read_unlock();
		}
		read_unlock_irqrestore(&f_owner->lock, flags);
	}
	return hidden;
}

/*
 * fcntl(F_SETOWN/F_SETOWN_EX) 可把隐藏 PID 写进文件 owner；
 * F_GETOWN/F_GETOWN_EX 则可能读回。这里在 LSM hook 入口拦截：
 * 写入命中返回 -ESRCH 阻止 do_fcntl。LSM hook 里的读取处理只是兜底，
 * 真正的读回过滤由 __arm64_sys_fcntl 入口提前返回空 owner 完成。
 */
static int qm_file_fcntl_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *file = (struct file *)regs->regs[0];
	unsigned int cmd = (unsigned int)regs->regs[1];
	unsigned long arg = regs->regs[2];
	bool set_owner = cmd == F_SETOWN || cmd == F_SETOWN_EX;
	bool get_owner = cmd == F_GETOWN || cmd == F_GETOWN_EX;
	struct f_owner_ex owner = {};
	enum pid_type pid_type = PIDTYPE_TGID;
	bool hidden = false;

	(void)p;
	if (!file || (!set_owner && !get_owner))
		return 0;
	if (set_owner) {
		if (cmd == F_SETOWN_EX) {
			if (QM_copy_from_user_nofault(&owner,
					(const void __user *)arg,
					sizeof(owner))) {
				regs->regs[0] = (unsigned long)-EFAULT;
				regs->pc = regs->regs[30];
				return 1;
			}
			if (owner.type == F_OWNER_PID)
				pid_type = PIDTYPE_TGID;
			else if (owner.type == F_OWNER_TID)
				pid_type = PIDTYPE_PID;
			else
				return 0;
		}
		{
			pid_t pid = cmd == F_SETOWN ? (pid_t)arg : owner.pid;

			if (pid > 0) {
				struct task_struct *task;

				rcu_read_lock();
				task = pid_task(find_vpid(pid), pid_type);
				if (task)
					hidden = pid_is_hidden(
						READ_ONCE(task->tgid));
				rcu_read_unlock();
			}
		}
		if (!hidden)
			return 0;
		g_QM_hide_hits++;
		regs->regs[0] = (unsigned long)-ESRCH;
		regs->pc = regs->regs[30];
		return 1;
	}
	if (!qm_f_owner_hidden(file, &pid_type))
		return 0;
	g_QM_hide_hits++;
	if (cmd == F_GETOWN)
		regs->regs[0] = 0;
	else {
		owner.type = pid_type == PIDTYPE_TGID ?
			F_OWNER_PID : F_OWNER_TID;
		if (QM_copy_to_user_nofault((void __user *)arg,
				&owner, sizeof(owner)))
			regs->regs[0] = (unsigned long)-EFAULT;
		else
			regs->regs[0] = 0;
	}
	regs->pc = regs->regs[30];
	return 1;
}

/*
 * security_file_fcntl 只能预置 F_GETOWN/F_GETOWN_EX 的结果，原生 do_fcntl
 * 随后仍会覆盖。syscall 入口再拦一次，命中时直接返回空 owner。
 */
static int qm_fcntl_sys_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sys = qm_wrap_regs(regs);
	unsigned int cmd;
	struct file *file;
	enum pid_type pid_type;

	(void)p;
	if (!sys)
		return 0;
	cmd = (unsigned int)sys->regs[1];
	if (cmd != F_GETOWN && cmd != F_GETOWN_EX)
		return 0;
	file = fget((int)sys->regs[0]);
	if (!file)
		return 0;
	if (!qm_f_owner_hidden(file, &pid_type)) {
		fput(file);
		return 0;
	}
	fput(file);
	g_QM_hide_hits++;
	if (cmd == F_GETOWN)
		return qm_skip_syscall(regs, 0);
	{
		struct f_owner_ex owner = {};

		owner.type = pid_type == PIDTYPE_TGID ?
			F_OWNER_PID : F_OWNER_TID;
		if (QM_copy_to_user_nofault((void __user *)sys->regs[2],
				&owner, sizeof(owner)))
			return qm_skip_syscall(regs, -EFAULT);
	}
	return qm_skip_syscall(regs, 0);
}
#endif

static struct kretprobe g_pid_readdir_krp;
static struct kprobe g_pid_lookup_kp;
static struct kprobe g_pid_revalidate_kp;
static int g_pid_readdir_reg;
static int g_pid_lookup_reg;
static int g_pid_revalidate_reg;
#if defined(CONFIG_ARM64)
static struct kprobe g_pid_pidfd_kp;
static struct kprobe g_pid_getpriority_kp;
static struct kprobe g_pid_clock_gettime_kp;
static struct kprobe g_pid_clock_getres_kp;
static struct kprobe g_pid_posix_timer_kp;
static struct kprobe g_pid_cgroup_kp;
static struct kprobe g_pid_binder_kp;
static struct kprobe g_pid_fcntl_kp;
static struct kprobe g_pid_fcntl_sys_kp;
static int g_pid_pidfd_reg;
static int g_pid_getpriority_reg;
static int g_pid_clock_gettime_reg;
static int g_pid_clock_getres_reg;
static int g_pid_posix_timer_reg;
static int g_pid_cgroup_reg;
static int g_pid_binder_reg;
static int g_pid_fcntl_reg;
static int g_pid_fcntl_sys_reg;
#endif

static int ensure_pid_registered(void)
{
	if (!READ_ONCE(hide_enable) || READ_ONCE(hide_mode) <= 0)
		return 0;

	if (!g_pid_readdir_reg) {
		memset(&g_pid_readdir_krp, 0, sizeof(g_pid_readdir_krp));
		g_pid_readdir_krp.kp.symbol_name = "proc_pid_readdir";
		g_pid_readdir_krp.entry_handler = qm_pid_readdir_entry;
		g_pid_readdir_krp.handler = qm_pid_readdir_ret;
		g_pid_readdir_krp.data_size =
			sizeof(struct hide_task_dir_context);
		g_pid_readdir_krp.maxactive = 32;
		if (QM_register_kretprobe(&g_pid_readdir_krp) == 0)
			g_pid_readdir_reg = 1;
		else {
			pr_info("[QM-hide] proc_pid_readdir 挂不上\n");
			g_pid_readdir_krp.kp.addr = NULL;
		}
	}
	if (!g_pid_lookup_reg) {
		memset(&g_pid_lookup_kp, 0, sizeof(g_pid_lookup_kp));
		g_pid_lookup_kp.symbol_name = "proc_pid_lookup";
		g_pid_lookup_kp.pre_handler = qm_pid_lookup_pre;
		if (QM_register_kprobe(&g_pid_lookup_kp) == 0)
			g_pid_lookup_reg = 1;
		else {
			pr_info("[QM-hide] proc_pid_lookup 挂不上\n");
			g_pid_lookup_kp.addr = NULL;
		}
	}
	if (!g_pid_revalidate_reg) {
		memset(&g_pid_revalidate_kp, 0, sizeof(g_pid_revalidate_kp));
		g_pid_revalidate_kp.symbol_name = "pid_revalidate";
		g_pid_revalidate_kp.pre_handler = qm_pid_revalidate_pre;
		if (QM_register_kprobe(&g_pid_revalidate_kp) == 0)
			g_pid_revalidate_reg = 1;
		else {
			pr_info("[QM-hide] pid_revalidate 挂不上\n");
			g_pid_revalidate_kp.addr = NULL;
		}
	}
#if defined(CONFIG_ARM64)
	if (!g_pid_pidfd_reg) {
		memset(&g_pid_pidfd_kp, 0, sizeof(g_pid_pidfd_kp));
		g_pid_pidfd_kp.symbol_name = "__arm64_sys_pidfd_open";
		g_pid_pidfd_kp.pre_handler = qm_pidfd_open_pre;
		if (QM_register_kprobe(&g_pid_pidfd_kp) == 0)
			g_pid_pidfd_reg = 1;
		else {
			pr_info("[QM-hide] __arm64_sys_pidfd_open 挂不上\n");
			g_pid_pidfd_kp.addr = NULL;
		}
	}
	if (!g_pid_getpriority_reg) {
		memset(&g_pid_getpriority_kp, 0,
		       sizeof(g_pid_getpriority_kp));
		g_pid_getpriority_kp.symbol_name = "__arm64_sys_getpriority";
		g_pid_getpriority_kp.pre_handler = qm_getpriority_pre;
		if (QM_register_kprobe(&g_pid_getpriority_kp) == 0)
			g_pid_getpriority_reg = 1;
		else {
			pr_info("[QM-hide] __arm64_sys_getpriority 挂不上\n");
			g_pid_getpriority_kp.addr = NULL;
		}
	}
	if (!g_pid_clock_gettime_reg) {
		memset(&g_pid_clock_gettime_kp, 0,
		       sizeof(g_pid_clock_gettime_kp));
		g_pid_clock_gettime_kp.symbol_name =
			"__arm64_sys_clock_gettime";
		g_pid_clock_gettime_kp.pre_handler = qm_clock_gettime_pre;
		if (QM_register_kprobe(&g_pid_clock_gettime_kp) == 0)
			g_pid_clock_gettime_reg = 1;
		else {
			pr_info("[QM-hide] __arm64_sys_clock_gettime 挂不上\n");
			g_pid_clock_gettime_kp.addr = NULL;
		}
	}
	if (!g_pid_clock_getres_reg) {
		memset(&g_pid_clock_getres_kp, 0,
		       sizeof(g_pid_clock_getres_kp));
		g_pid_clock_getres_kp.symbol_name =
			"__arm64_sys_clock_getres";
		g_pid_clock_getres_kp.pre_handler = qm_clock_gettime_pre;
		if (QM_register_kprobe(&g_pid_clock_getres_kp) == 0)
			g_pid_clock_getres_reg = 1;
		else {
			pr_info("[QM-hide] __arm64_sys_clock_getres 挂不上\n");
			g_pid_clock_getres_kp.addr = NULL;
		}
	}
	if (!g_pid_posix_timer_reg) {
		memset(&g_pid_posix_timer_kp, 0,
		       sizeof(g_pid_posix_timer_kp));
		g_pid_posix_timer_kp.symbol_name = "posix_cpu_timer_create";
		g_pid_posix_timer_kp.pre_handler =
			qm_posix_cpu_timer_create_pre;
		if (QM_register_kprobe(&g_pid_posix_timer_kp) == 0)
			g_pid_posix_timer_reg = 1;
		else {
			pr_info("[QM-hide] posix_cpu_timer_create 挂不上\n");
			g_pid_posix_timer_kp.addr = NULL;
		}
	}
	if (!g_pid_cgroup_reg) {
		memset(&g_pid_cgroup_kp, 0, sizeof(g_pid_cgroup_kp));
		g_pid_cgroup_kp.symbol_name = "cgroup_seqfile_show";
		g_pid_cgroup_kp.pre_handler = qm_cgroup_seqfile_show_pre;
		if (QM_register_kprobe(&g_pid_cgroup_kp) == 0)
			g_pid_cgroup_reg = 1;
		else {
			pr_info("[QM-hide] cgroup_seqfile_show 挂不上\n");
			g_pid_cgroup_kp.addr = NULL;
		}
	}
	if (!g_pid_binder_reg) {
		memset(&g_pid_binder_kp, 0, sizeof(g_pid_binder_kp));
		g_pid_binder_kp.symbol_name = "binder_ioctl";
		g_pid_binder_kp.pre_handler = qm_binder_ioctl_pre;
		if (QM_register_kprobe(&g_pid_binder_kp) == 0)
			g_pid_binder_reg = 1;
		else {
			pr_info("[QM-hide] binder_ioctl 挂不上\n");
			g_pid_binder_kp.addr = NULL;
		}
	}
	if (!g_pid_fcntl_reg) {
		memset(&g_pid_fcntl_kp, 0, sizeof(g_pid_fcntl_kp));
		g_pid_fcntl_kp.symbol_name = "security_file_fcntl";
		g_pid_fcntl_kp.pre_handler = qm_file_fcntl_pre;
		if (QM_register_kprobe(&g_pid_fcntl_kp) == 0)
			g_pid_fcntl_reg = 1;
		else {
			pr_info("[QM-hide] security_file_fcntl 挂不上\n");
			g_pid_fcntl_kp.addr = NULL;
		}
	}
	if (!g_pid_fcntl_sys_reg) {
		memset(&g_pid_fcntl_sys_kp, 0,
		       sizeof(g_pid_fcntl_sys_kp));
		g_pid_fcntl_sys_kp.symbol_name = "__arm64_sys_fcntl";
		g_pid_fcntl_sys_kp.pre_handler = qm_fcntl_sys_pre;
		if (QM_register_kprobe(&g_pid_fcntl_sys_kp) == 0)
			g_pid_fcntl_sys_reg = 1;
		else {
			pr_info("[QM-hide] __arm64_sys_fcntl 挂不上\n");
			g_pid_fcntl_sys_kp.addr = NULL;
		}
	}
#endif
	g_pid_probe_count = g_pid_readdir_reg + g_pid_lookup_reg +
			    g_pid_revalidate_reg;
#if defined(CONFIG_ARM64)
	g_pid_probe_count += g_pid_pidfd_reg + g_pid_getpriority_reg +
			     g_pid_clock_gettime_reg + g_pid_clock_getres_reg +
			     g_pid_posix_timer_reg +
			     g_pid_cgroup_reg + g_pid_binder_reg +
			     g_pid_fcntl_reg + g_pid_fcntl_sys_reg;
#endif
	g_QM_hide_probes = hide_gd_n + kp_filldir_n + kp_proc_lookup_reg +
			   g_pid_probe_count;
	return g_pid_probe_count ? 0 : -ENOENT;
}

int QM_hide_mode_get(void)
{
	return READ_ONCE(hide_mode);
}
static int hide_file_mode(const char *path, u8 mode)
{
	const char *base;
	struct dentry *dir = NULL;
	struct path p;
	int i;
	int ret;
	base = strrchr(path, '/');
	base = base ? base + 1 : path;
	if (strlen(base) >= NAME_MAX)
		return -EINVAL;
	if (qm_hide_resolve_path()) {
		pr_warn_once("[QM-hide] kern_path/path_put unresolved\n");
	} else if (qm_hide_kern_path(path, LOOKUP_PARENT, &p) == 0) {
		dir = dget(p.dentry);
		qm_hide_path_put(&p);
	}
	if (hidden_file_count >= MAX_HIDDEN_FILES)
		goto enospc;
	for (i = 0; i < hidden_file_count; i++)
		if (!strcmp(hidden_files[i], base) &&
		    hidden_file_dirs[i] == dir) {
			if (mode == HIDE_FILE_ALL ||
			    hidden_file_modes[i] == HIDE_FILE_ALL)
				hidden_file_modes[i] = HIDE_FILE_ALL;
			if (dir)
				dput(dir);
			return ensure_registered();
		}
	strncpy(hidden_files[hidden_file_count], base, NAME_MAX - 1);
	hidden_file_dirs[hidden_file_count] = dir;
	hidden_file_modes[hidden_file_count] = mode;
	hidden_file_count++;
	ret = ensure_registered();
	if (ret)
		pr_info("[QM-hide] hide_file(%s) 注册探针失败 ret=%d\n", base, ret);
	return ret;
enospc:
	if (dir)
		dput(dir);
	return -ENOSPC;
}

int hide_file(const char *path)
{
	return hide_file_mode(path, HIDE_FILE_ALL);
}

int hide_file_untrusted(const char *path)
{
	return hide_file_mode(path, HIDE_FILE_UNTRUSTED);
}
int hide_process(pid_t pid)
{
	int i;
	int ret;
	if (pid <= 0)
		return -EINVAL;
	if (hidden_pid_count >= MAX_HIDDEN_PIDS)
		return -ENOSPC;
	for (i = 0; i < hidden_pid_count; i++)
		if (hidden_pids[i] == pid)
			return ensure_pid_registered();
	hidden_pids[hidden_pid_count++] = pid;
	ret = ensure_pid_registered();
	pr_info("[QM-hide] hide_process(pid=%d) 探针 ret=%d 已登记=%d\n", pid, ret, hidden_pid_count);
	return ret;
}

int hide_forget_pid(pid_t pid)
{
	int i, j = 0, n = 0;

	if (pid <= 0)
		return 0;
	for (i = 0; i < hidden_pid_count; i++) {
		if (hidden_pids[i] == pid) {
			n++;
			continue;
		}
		hidden_pids[j++] = hidden_pids[i];
	}
	for (; j < hidden_pid_count; j++)
		hidden_pids[j] = 0;
	hidden_pid_count = j;
	return n;
}
/*
 * 回收已退出进程的隐藏登记。
 * hidden_pids[] 存的是数字 pid，name_is_hidden_pid() 按数字匹配 ——
 * pid 一旦被复用，就会把新进程（包括客户端自己）的 /proc/<pid> 一起抹掉；
 * 而且 64 个槽满了之后 hide_process() 恒返回 -ENOSPC，隐藏静默失效。
 */
int QM_hide_reap(void)
{
	int i = 0, j = 0, n = 0;

	while (i < hidden_pid_count) {
		pid_t p = hidden_pids[i];
		struct pid *pid = QM_find_get_pid(p);
		bool alive = false;

		if (pid) {
			struct task_struct *t = get_pid_task(pid, PIDTYPE_PID);

			if (t) {
				alive = pid_alive(t);
				put_task_struct(t);
			}
			put_pid(pid);
		}
		if (alive)
			hidden_pids[j++] = p;
		else
			n++;
		i++;
	}
	for (; j < hidden_pid_count; j++)
		hidden_pids[j] = 0;
	hidden_pid_count = j;
	if (n)
		pr_info("[QM-hide] 回收 %d 个已退出进程的隐藏登记 (剩 %d)\n",
			n, j);
	return n;
}

int unhide_all(void)
{
	int i;

	if (g_pid_readdir_reg) {
		QM_unregister_kretprobe(&g_pid_readdir_krp);
		g_pid_readdir_krp.kp.addr = NULL;
		g_pid_readdir_reg = 0;
	}
	if (g_pid_lookup_reg) {
		QM_unregister_kprobe(&g_pid_lookup_kp);
		g_pid_lookup_reg = 0;
	}
	if (g_pid_revalidate_reg) {
		QM_unregister_kprobe(&g_pid_revalidate_kp);
		g_pid_revalidate_reg = 0;
	}
#if defined(CONFIG_ARM64)
	if (g_pid_pidfd_reg) {
		QM_unregister_kprobe(&g_pid_pidfd_kp);
		g_pid_pidfd_reg = 0;
	}
	if (g_pid_getpriority_reg) {
		QM_unregister_kprobe(&g_pid_getpriority_kp);
		g_pid_getpriority_reg = 0;
	}
	if (g_pid_clock_gettime_reg) {
		QM_unregister_kprobe(&g_pid_clock_gettime_kp);
		g_pid_clock_gettime_reg = 0;
	}
	if (g_pid_clock_getres_reg) {
		QM_unregister_kprobe(&g_pid_clock_getres_kp);
		g_pid_clock_getres_reg = 0;
	}
	if (g_pid_posix_timer_reg) {
		QM_unregister_kprobe(&g_pid_posix_timer_kp);
		g_pid_posix_timer_reg = 0;
	}
	if (g_pid_cgroup_reg) {
		QM_unregister_kprobe(&g_pid_cgroup_kp);
		g_pid_cgroup_reg = 0;
	}
	if (g_pid_binder_reg) {
		QM_unregister_kprobe(&g_pid_binder_kp);
		g_pid_binder_reg = 0;
	}
	if (g_pid_fcntl_reg) {
		QM_unregister_kprobe(&g_pid_fcntl_kp);
		g_pid_fcntl_reg = 0;
	}
	if (g_pid_fcntl_sys_reg) {
		QM_unregister_kprobe(&g_pid_fcntl_sys_kp);
		g_pid_fcntl_sys_reg = 0;
	}
#endif
	g_pid_probe_count = 0;
	while (hide_gd_n > 0) {
		struct kretprobe *krp = &hide_gd_krp[--hide_gd_n];
		QM_unregister_kretprobe(krp);
		krp->kp.addr = NULL;
	}
	while (kp_filldir_n > 0)
		QM_unregister_kprobe(&kp_filldir[--kp_filldir_n]);
	if (kp_proc_lookup_reg) {
		QM_unregister_kprobe(&kp_proc_lookup);
		kp_proc_lookup_reg = 0;
	}
	g_QM_hide_probes = 0;
	for (i = 0; i < hidden_file_count; i++) {
		if (hidden_file_dirs[i]) {
			dput(hidden_file_dirs[i]);
			hidden_file_dirs[i] = NULL;
		}
	}
	memset(hidden_files, 0, sizeof(hidden_files));
	memset(hidden_file_modes, 0, sizeof(hidden_file_modes));
	memset(hidden_pids, 0, sizeof(hidden_pids));
	hidden_file_count = 0;
	hidden_pid_count = 0;
	return 0;
}
MODULE_LICENSE("GPL");
