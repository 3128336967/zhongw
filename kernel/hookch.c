#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/percpu.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/list.h>
#include <linux/jiffies.h>
#include <linux/capability.h>
#include <linux/uidgid.h>
#include <linux/ptrace.h>
#include <linux/ktime.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/version.h>
#include <linux/wait.h>
#include <generated/uapi/linux/version.h>
#include "compat.h"
#include "comm.h"
#include "memory.h"
#include "sym.h"
#include "resolve.h"
#include "qm_hmac.h"
#include "hookch.h"
#include "rthook.h"

#define PFX "[QM-hook] "

/*
 * hook 入口在途计数：inline/table/trampoline 已经跳到模块代码，但
 * QM_dispatch_ioctl 的 active 计数还没开始，卸载只等 dispatch 会漏掉这
 * 个窗口。所有入口（含 kretprobe 回退）进入/退出时计数，卸载在拆掉
 * 入口后等待归零。
 */
static atomic_t g_hook_inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_hook_inflight_wq);

static inline void qm_hook_enter(void)
{
	atomic_inc(&g_hook_inflight);
}

static inline void qm_hook_exit(void)
{
	if (atomic_dec_and_test(&g_hook_inflight))
		wake_up_all(&g_hook_inflight_wq);
}

void QM_hook_quiesce(void)
{
	wait_event(g_hook_inflight_wq,
		   atomic_read(&g_hook_inflight) == 0);
}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
typedef int (*qm_task_work_add_t)(struct task_struct *,
				  struct callback_head *,
				  enum task_work_notify_mode);
#else
typedef int (*qm_task_work_add_t)(struct task_struct *,
				  struct callback_head *, bool);
#endif
/*
 * 5.4 只有按函数指针取消的 task_work_cancel(task, func)；
 * 5.10+ 提供 task_work_cancel_func(task, func)，同时 task_work_cancel()
 * 已经改成按 callback 指针取消。这里保存按函数指针取消的版本：
 * 运行时优先解析 task_work_cancel_func，找不到再回退旧名称，避免用错
 * 符号/签名而触发 KCFI。
 */
typedef struct callback_head *(*qm_task_work_cancel_t)(
	struct task_struct *, void (*)(struct callback_head *));
static qm_task_work_add_t qm_task_work_add_ptr;
static qm_task_work_cancel_t qm_task_work_cancel_ptr;
static LIST_HEAD(g_tw_list);
static DEFINE_SPINLOCK(g_tw_lock);
static unsigned long g_tw_block_until;

#define QM_TW_BLOCK_MS	2000

/*
 * 删除模块前暂停 2 秒新请求入队：
 *  - 期间 krp_ret/paras_ret 不再生成 task_work，避免刚取消完又冒出新引用；
 *  - QM_dispatch_ioctl 也直接返回 -ENODEV，让已在执行的长请求尽快结束；
 *  - 若本次 rmmod 因正在执行的请求而失败，2 秒后自动恢复，模块仍可用。
 */
static bool qm_tw_is_blocked(void)
{
	unsigned long until = READ_ONCE(g_tw_block_until);

	return until && time_before(jiffies, until);
}

bool QM_tw_blocked(void)
{
	return qm_tw_is_blocked();
}

/* task_work_add/cancel 在 GKI 上不导出，初始化阶段解析一次，回调里只调指针。 */
void QM_tw_init(void)
{
	if (!qm_task_work_add_ptr)
		qm_task_work_add_ptr = (qm_task_work_add_t)
			QM_resolve_sym("task_work_add");
	if (!qm_task_work_cancel_ptr) {
		qm_task_work_cancel_ptr = (qm_task_work_cancel_t)
			QM_resolve_sym("task_work_cancel_func");
		if (!qm_task_work_cancel_ptr)
			qm_task_work_cancel_ptr = (qm_task_work_cancel_t)
				QM_resolve_sym("task_work_cancel");
	}
	if (!qm_task_work_add_ptr)
		pr_warn(PFX "task_work_add 未解析到, kretprobe 兜底不可用\n");
	if (!qm_task_work_cancel_ptr)
		pr_warn(PFX "task_work_cancel 未解析到, 卸载时无法取消挂起请求\n");
}

static void qm_tw_run(struct callback_head *cb)
{
	struct qm_tw *tw = container_of(cb, struct qm_tw, cb);
	unsigned long flags;

	tw->run(tw);
	spin_lock_irqsave(&g_tw_lock, flags);
	list_del(&tw->node);
	spin_unlock_irqrestore(&g_tw_lock, flags);
	put_task_struct(tw->task);
	kfree(tw);
	/* 必须是本模块最后一条可能执行的指令，之后内核才允许真正卸载 */
	module_put(THIS_MODULE);
}

int QM_tw_submit(struct qm_tw *tw, void (*run)(struct qm_tw *))
{
	unsigned long flags;
	int ret;

	if (!qm_task_work_add_ptr || !run)
		return -ENOENT;
	if (qm_tw_is_blocked())
		return -EBUSY;
	tw->run = run;
	tw->task = current;
	get_task_struct(tw->task);
	init_task_work(&tw->cb, qm_tw_run);
	if (!try_module_get(THIS_MODULE)) {
		put_task_struct(tw->task);
		return -ENOENT;
	}
	spin_lock_irqsave(&g_tw_lock, flags);
	if (qm_tw_is_blocked()) {
		spin_unlock_irqrestore(&g_tw_lock, flags);
		put_task_struct(tw->task);
		module_put(THIS_MODULE);
		return -EBUSY;
	}
	list_add_tail(&tw->node, &g_tw_list);
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
	ret = qm_task_work_add_ptr(current, &tw->cb, TWA_RESUME);
#else
	ret = qm_task_work_add_ptr(current, &tw->cb, false);
#endif
	if (ret) {
		list_del(&tw->node);
		spin_unlock_irqrestore(&g_tw_lock, flags);
		put_task_struct(tw->task);
		module_put(THIS_MODULE);
		return ret;
	}
	spin_unlock_irqrestore(&g_tw_lock, flags);
	return 0;
}

/*
 * 可从 kprobe 上下文调用：不睡眠。
 * 取消尚未执行的 task_work 并立即释放它们持有的模块引用；
 * 已经跑起来的回调只能等它自然结束，由调用方稍后重试卸载。
 */
void QM_tw_quiesce_for_rmmod(void)
{
	unsigned long flags;
	LIST_HEAD(dead);

	spin_lock_irqsave(&g_tw_lock, flags);
	WRITE_ONCE(g_tw_block_until,
		   jiffies + msecs_to_jiffies(QM_TW_BLOCK_MS));
	if (qm_task_work_cancel_ptr) {
		while (!list_empty(&g_tw_list)) {
			struct qm_tw *tw, *found = NULL;
			struct callback_head *cb;

			list_for_each_entry(tw, &g_tw_list, node) {
				cb = qm_task_work_cancel_ptr(tw->task, qm_tw_run);
				if (cb) {
					found = container_of(cb, struct qm_tw, cb);
					list_move(&found->node, &dead);
					break;
				}
			}
			if (!found)
				break;
		}
	}
	spin_unlock_irqrestore(&g_tw_lock, flags);
	while (!list_empty(&dead)) {
		struct qm_tw *tw = list_first_entry(&dead, struct qm_tw, node);

		list_del_init(&tw->node);
		put_task_struct(tw->task);
		kfree(tw);
		module_put(THIS_MODULE);
	}
}

static int (*g_raw_printk)(const char *fmt, ...);

static void hook_log(const char *fmt, ...)
{
	char buf[192];
	va_list ap;
	int n;

	if (!g_raw_printk) {
		unsigned long a = QM_kallsyms_lookup_name("printk");

		if (!a)
			a = QM_kallsyms_lookup_name("_printk");
		g_raw_printk = (int (*)(const char *, ...))a;
	}
	if (!g_raw_printk)
		return;
	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n > 0)
		g_raw_printk("%s", buf);
}

static unsigned int g_chan_seen;
static unsigned int g_chan_hit;
static unsigned int g_chan_bad;
static unsigned int g_chan_probe_seen;   /* 权限判定之前就命中探测 fd 的次数 */
static unsigned int g_chan_last_fd;      /* 最后一次进入 hook 时的 fd */
module_param_named(chan_probe_seen, g_chan_probe_seen, uint, 0444);
module_param_named(chan_last_fd, g_chan_last_fd, uint, 0444);
MODULE_PARM_DESC(chan_probe_seen, "只读: 进入 hook 且 fd==0x69F 的次数(权限判定前)");
MODULE_PARM_DESC(chan_last_fd, "只读: 最近一次进入 hook 的 fd");
module_param_named(chan_seen, g_chan_seen, uint, 0444);
module_param_named(chan_hit, g_chan_hit, uint, 0444);
module_param_named(chan_bad, g_chan_bad, uint, 0444);
MODULE_PARM_DESC(chan_seen, "只读: hook 进入次数");
MODULE_PARM_DESC(chan_hit, "只读: 放行到 dispatch 次数");
MODULE_PARM_DESC(chan_bad, "只读: 被拒绝次数");

#ifndef QM_BUILD_STAMP
#define QM_BUILD_STAMP "dev"
#endif
static char g_chan_build[40] = QM_BUILD_STAMP;
module_param_string(chan_build, g_chan_build, sizeof(g_chan_build), 0444);
MODULE_PARM_DESC(chan_build, "只读: 构建时间戳，用于确认刷的是哪一版");

static char g_chan_stage[48] = "boot";
module_param_string(chan_stage, g_chan_stage, sizeof(g_chan_stage), 0444);
MODULE_PARM_DESC(chan_stage, "只读: 初始化阶段标记");

static char g_chan_engine[32] = "init";
module_param_string(chan_engine, g_chan_engine, sizeof(g_chan_engine), 0444);
MODULE_PARM_DESC(chan_engine, "只读: 当前通道引擎 inline / kretprobe / off");

/*
 * 默认 1：默认 0 时 QM_hook_install() 直接返回，一个 hook 都不装，
 * 用户态 probe 必然失败（“加载了但连不上”）。要隔离崩溃时显式给 chan_install=0。
 */
static int chan_install = 1;
module_param_named(chan_install, chan_install, int, 0444);
MODULE_PARM_DESC(chan_install, "0=不安装任何 hook 1=安装通道(默认)");

static int hook_engine = 4;
module_param(hook_engine, int, 0644);
MODULE_PARM_DESC(hook_engine,
	"4/0=rethook->inline->kretprobe(默认4) 3=改写 sys_call_table"
	"(ColorOS/和平精英完整性检测会哈希该表,慎用) 2=仅内联 1=仅kretprobe");

static int hook_kprobe_fb = 1;
module_param(hook_kprobe_fb, int, 0644);
MODULE_PARM_DESC(hook_kprobe_fb,
	"1=内联失败自动回退 kretprobe(默认, 保证能连; 会有掉帧) 0=不回退");

static int chan_strict;
module_param(chan_strict, int, 0644);
MODULE_PARM_DESC(chan_strict, "1=只接受带 MAC 的帧(推荐) 0=兼容直呼");

static bool g_on;
static bool g_inline;
static const char *g_engine = "off";
static atomic64_t g_hits = ATOMIC64_INIT(0);
static atomic64_t g_reqs = ATOMIC64_INIT(0);
static atomic64_t g_bad = ATOMIC64_INIT(0);
static u8  g_chan_key[32];
static bool g_chan_key_ok;
static unsigned long g_target;
static unsigned long g_saved[4];

/*
 * 通道 MAC 密钥由固定的握手标签派生：QM.ko 与用户态
 * （user/QM-对接头文件.h）用同一套算法，双方能得到同一把密钥。
 * 通道 MAC 只用于防伪造/防重放。
 */
static void chan_key_build(void)
{
	static const char tag[] = "QM-CHAN-V1";
	unsigned int tl = sizeof(tag) - 1;

	qm_hmac_sha256((const qm_u8 *)tag, tl, (const qm_u8 *)tag, tl,
		       g_chan_key);
	g_chan_key_ok = true;
}

void QM_hook_stage(const char *s)
{
	strscpy(g_chan_stage, s, sizeof(g_chan_stage));
}

void QM_hook_chan_key(const u8 **key, unsigned int *len)
{
	if (key) *key = g_chan_key_ok ? g_chan_key : NULL;
	if (len) *len = g_chan_key_ok ? sizeof(g_chan_key) : 0;
}

struct chan_slot {
	u32 tgid;
	u32 last_seq;
	u64 stamp;
};

static struct chan_slot g_chan[16];
static DEFINE_SPINLOCK(g_chan_lock);

static bool chan_replay_ok(u32 tgid, u32 seq)
{
	unsigned long flags;
	int i, victim = 0;
	bool ok = false;

	spin_lock_irqsave(&g_chan_lock, flags);
	for (i = 0; i < ARRAY_SIZE(g_chan); i++) {
		if (g_chan[i].tgid == tgid) {
			if (seq > g_chan[i].last_seq && seq - g_chan[i].last_seq < 4096) {
				g_chan[i].last_seq = seq;
				g_chan[i].stamp = jiffies;
				ok = true;
			}
			goto out;
		}
		if (g_chan[i].stamp < g_chan[victim].stamp)
			victim = i;
	}
	g_chan[victim].tgid = tgid;
	g_chan[victim].last_seq = seq;
	g_chan[victim].stamp = jiffies;
	ok = true;
out:
	spin_unlock_irqrestore(&g_chan_lock, flags);
	return ok;
}

static long chan_call(u32 op, unsigned long arg)
{
	atomic64_inc(&g_hits);

	if (op == QM_HOOK_PROBE_OP)
		return (long)QM_CHAN_PROBE_OK;

	atomic64_inc(&g_reqs);
	return QM_dispatch_ioctl(op, arg);
}

static __maybe_unused long chan_frame(unsigned long uptr)
{
	struct QM_chan_frame f;
	u8 calc[32];

	if (!uptr)
		return -EINVAL;
	if (copy_from_user(&f, (void __user *)uptr, sizeof(f)))
		return -EFAULT;
	if (f.magic != QM_CHAN_MAGIC || f.ver != QM_CHAN_VER)
		goto bad;

	if (!g_chan_key_ok)
		goto bad;
	qm_hmac_sha256(g_chan_key, sizeof(g_chan_key), (const qm_u8 *)&f,
		       QM_CHAN_FRAME_LEN - QM_CHAN_MAC_LEN, calc);
	if (memcmp(calc, f.mac, QM_CHAN_MAC_LEN))
		goto bad;
	if (!chan_replay_ok((u32)current->tgid, f.seq))
		goto bad;

	atomic64_inc(&g_hits);
	atomic64_inc(&g_reqs);
	return QM_dispatch_ioctl(f.op, (unsigned long)f.arg);
bad:
	atomic64_inc(&g_bad);
	return -EPERM;
}

static bool chan_allowed(const struct pt_regs *regs)
{
	unsigned long fd = regs->regs[0];

	WRITE_ONCE(g_chan_seen, READ_ONCE(g_chan_seen) + 1);
	WRITE_ONCE(g_chan_last_fd, (unsigned int)fd);
	if (fd == QM_RT_FD_PROBE)
		WRITE_ONCE(g_chan_probe_seen, READ_ONCE(g_chan_probe_seen) + 1);
	/* uid_eq 比的是 kuid；非初始 user ns 里会恒假，故同时看 .val 与 cap */
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
	    !uid_eq(current_uid(), GLOBAL_ROOT_UID) &&
	    current_euid().val != 0 && current_uid().val != 0 &&
	    !capable(CAP_SYS_ADMIN)) {
		WRITE_ONCE(g_chan_bad, READ_ONCE(g_chan_bad) + 1);
		return false;
	}
	/* RT 方式：fd 直接编码操作码（基址 0x5A0，避免与 RT 的 0x259 冲突） */
	if (fd < QM_RT_FD_BASE || fd > QM_RT_FD_LAST)
		return false;
	WRITE_ONCE(g_chan_hit, READ_ONCE(g_chan_hit) + 1);
	return true;
}

static long chan_dispatch(const struct pt_regs *regs)
{
	struct QM_rt_hdr h;
	unsigned long fd = regs->regs[0];
	void __user *uptr = (void __user *)regs->regs[1];
	unsigned int idx;
	unsigned int op;

	idx = (unsigned int)(fd - QM_RT_FD_BASE);
	op = (unsigned int)QM_OP_BASE | idx;

	if (op == QM_HOOK_PROBE_OP)
		return (long)QM_CHAN_PROBE_OK;

	if (!uptr)
		return -EFAULT;
	if (copy_from_user(&h, uptr, sizeof(h))) {
		atomic64_inc(&g_bad);
		return -EFAULT;
	}
	return chan_call(op, (unsigned long)h.a);
}

/*
 * kretprobe 回调处于原子上下文，不能直接做 copy_from_user / 取互斥锁。
 * 把请求复制到 task_work，在目标从 ioctl 返回用户态前执行；此时拥有完整
 * 的 current/mm 上下文，可以安全地走 chan_dispatch。
 */
struct qm_hook_tw {
	struct qm_tw tw;
	struct pt_regs *ur;
	unsigned long fd;
	unsigned long arg;
};

static void qm_hook_tw_run(struct qm_tw *twt)
{
	struct qm_hook_tw *tw = container_of(twt, struct qm_hook_tw, tw);
	struct pt_regs saved;

	memset(&saved, 0, sizeof(saved));
	saved.regs[0] = tw->fd;
	saved.regs[1] = tw->arg;
	if (tw->ur)
		tw->ur->regs[0] = (unsigned long)chan_dispatch(&saved);
}

int QM_hook_prctl_c(const struct pt_regs *regs, long *out)
{
	long ret = 0;

	qm_hook_enter();
	if (!READ_ONCE(g_on))
		goto out;
	if (!chan_allowed(regs))
		goto out;
	*out = chan_dispatch(regs);
	ret = 1;
out:
	qm_hook_exit();
	return ret;
}

/* 表钩子：sys_call_table[__NR_ioctl] 直接指向本 shim */
u64 QM_table_orig;

extern char QM_hook_tramp[];
extern char QM_hook_tramp_back[];
extern char QM_hook_shim[];

asm(
".pushsection .text\n"
".global QM_hook_shim\n"
".align 4\n"
"QM_hook_shim:\n"
"	.inst	0xd50324df\n"
"	// QM_hook_prctl_c is a normal C function and clobbers x0-x18.\n"
"	// Save/restore all caller-saved registers across the C call so\n"
"	// pass-through ioctls replay the target prologue with real args.\n"
"	stp	x29, x30, [sp, #-176]!\n"
"	mov	x29, sp\n"
"	stp	x0, x1, [sp, #16]\n"
"	stp	x2, x3, [sp, #32]\n"
"	stp	x4, x5, [sp, #48]\n"
"	stp	x6, x7, [sp, #64]\n"
"	stp	x8, x9, [sp, #80]\n"
"	stp	x10, x11, [sp, #96]\n"
"	stp	x12, x13, [sp, #112]\n"
"	stp	x14, x15, [sp, #128]\n"
"	stp	x16, x17, [sp, #144]\n"
"	str	x18, [sp, #160]\n"
"	add	x1, sp, #168\n"
"	bl	QM_hook_prctl_c\n"
"	cbnz	w0, 1f\n"
"	ldp	x0, x1, [sp, #16]\n"
"	ldp	x2, x3, [sp, #32]\n"
"	ldp	x4, x5, [sp, #48]\n"
"	ldp	x6, x7, [sp, #64]\n"
"	ldp	x8, x9, [sp, #80]\n"
"	ldp	x10, x11, [sp, #96]\n"
"	ldp	x12, x13, [sp, #112]\n"
"	ldp	x14, x15, [sp, #128]\n"
"	ldp	x16, x17, [sp, #144]\n"
"	ldr	x18, [sp, #160]\n"
"	ldp	x29, x30, [sp], #176\n"
"	b	QM_hook_tramp\n"
"1:\n"
"	ldr	x0, [sp, #168]\n"
"	ldp	x29, x30, [sp], #176\n"
"	ret\n"
".global QM_hook_tramp\n"
".align 4\n"
"QM_hook_tramp:\n"
"	.word 0\n"
"	.word 0\n"
"	.word 0\n"
"	.word 0\n"
"	ldr	x16, QM_hook_tramp_back\n"
"	br	x16\n"
".global QM_hook_tramp_back\n"
".align 3\n"
"QM_hook_tramp_back:\n"
"	.quad 0\n"
".popsection\n");

static int forcerw_patch(unsigned long addr, const void *buf, size_t len)
{
	unsigned long page = addr & PAGE_MASK;
	size_t off = (size_t)(addr & ~PAGE_MASK);
	int r = QM_force_kernel_page_rw(page, true);

	if (r)
		return r;
	memcpy((void *)(page + off), buf, len);
	QM_flush_kernel_code((void *)page, PAGE_SIZE);
	(void)QM_force_kernel_page_rw(page, false);
	return 0;
}

static int inline_patch(unsigned long addr, const void *buf, size_t len)
{
	int r = QM_patch_kernel_text(addr, buf, len);

	if (r) {
		hook_log(PFX "patch(text) 失败 %d, 改用直接置页可写\n", r);
		r = forcerw_patch(addr, buf, len);
	}
	return r;
}

/*
 * aarch64_insn_patch_text() 内部会 stop_machine 并做 I-cache 同步，
 * 比“物理页写入 + 本核刷缓存”安全得多。GKI 上它通常不导出，运行时解析；
 * 解析不到才退回旧的 inline_patch（并广播刷一次 I-cache）。
 */
#define QM_PATCH_TEXT_INSNS 16
/*
 * Must match arch/arm64/include/asm/patching.h:
 *   int aarch64_insn_patch_text(void *addrs[], u32 insns[], int cnt);
 * The previous single-address prototype had a different KCFI type and made
 * this indirect call panic on CFI-enabled kernels.
 */
typedef int (*qm_patch_text_fn)(void *addrs[], u32 insns[], int num);
static qm_patch_text_fn g_qm_patch_text;

static void inline_flush_ipi(void *info)
{
	unsigned long addr = (unsigned long)info;

	QM_flush_kernel_code((void *)addr, 64);
}

static int inline_patch_code(unsigned long addr, const void *buf, size_t len)
{
	void *addrs[QM_PATCH_TEXT_INSNS];
	u32 insns[QM_PATCH_TEXT_INSNS];
	int r, count, i;

	if (!addr || !buf || (addr & 3) || !len || (len & 3))
		return -EINVAL;
	count = (int)(len / 4);
	if (count <= 0 || count > QM_PATCH_TEXT_INSNS)
		return -EINVAL;
	memcpy(insns, buf, (size_t)count * sizeof(insns[0]));
	for (i = 0; i < count; i++)
		addrs[i] = (void *)(addr + (unsigned long)i * 4);
	if (!g_qm_patch_text)
		g_qm_patch_text = (qm_patch_text_fn)
			QM_resolve_sym("aarch64_insn_patch_text");
	if (g_qm_patch_text)
		return g_qm_patch_text(addrs, insns, count);
	r = inline_patch(addr, buf, len);
	if (r == 0)
		on_each_cpu(inline_flush_ipi, (void *)addr, 1);
	return r;
}

/*
 * 这四个入口指令会被原样复制到 QM_hook_tramp 重放。
 * PC 相对/分支指令换地址后语义会变，必须拒绝。
 * HINT 空间里的 PAC/NOP 与 SCS 压栈指令都不依赖 PC，可以安全地在跳板
 * 里重放；6.1 GKI 的 syscall wrapper 恰好以 SCS 压栈 + paciasp 开头，
 * 旧实现把 paciasp 也一并拒绝，导致所有带内核 PAC 的机器都退化到
 * kretprobe，既慢又让请求持有的模块引用阻塞卸载。
 * 只有 BTI_KERNEL 开启时，函数入口的 bti 指令是间接调用者要求必须
 * 保留的，继续回退。
 */
static bool inline_insn_needs_reloc(u32 insn)
{
	if ((insn & 0x7c000000u) == 0x14000000u)   /* B / BL */
		return true;
	if ((insn & 0xff000010u) == 0x54000000u)   /* B.cond */
		return true;
	if ((insn & 0x7e000000u) == 0x34000000u)   /* CBZ / CBNZ */
		return true;
	if ((insn & 0x7e000000u) == 0x36000000u)   /* TBZ / TBNZ */
		return true;
	if ((insn & 0x9f000000u) == 0x10000000u)   /* ADR */
		return true;
	if ((insn & 0x9f000000u) == 0x90000000u)   /* ADRP */
		return true;
	if ((insn & 0x3b000000u) == 0x18000000u)   /* LDR/PRFM literal */
		return true;
	if ((insn & 0xfe000000u) == 0xd6000000u)   /* BR/BLR/RET/BRAA... */
		return true;
	if ((insn & 0xfffff000u) == 0xd5032000u) {  /* HINT 空间 */
#if defined(CONFIG_ARM64_BTI_KERNEL)
		/* 入口 bti c/j/jc：被间接调用时必须留在原地址 */
		if ((insn & 0xfffffc1fu) == 0xd503241fu)
			return true;
#endif
		return false;
	}
	return false;
}

static int inline_install(unsigned long target)
{
	u8 stub[16];
	unsigned long shim = (unsigned long)QM_hook_shim;
	unsigned long back = target + 16;
	int i, ret;

	if (!target)
		return -EINVAL;
	for (i = 0; i < 4; i++) {
		u32 insn;

		memcpy(&insn, (const void *)(target + i * 4), sizeof(insn));
		if (inline_insn_needs_reloc(insn)) {
			hook_log(PFX "目标前导指令 0x%x 需要重定位, 拒绝内联\n",
				 insn);
			return -EOPNOTSUPP;
		}
	}
	memcpy(g_saved, (const void *)target, sizeof(g_saved));

	ret = inline_patch_code((unsigned long)QM_hook_tramp, g_saved, 16);
	if (ret)
		return ret;
	/*
	 * QM_hook_tramp 的汇编已经自带了
	 *   ldr x16, QM_hook_tramp_back; br x16; .quad 0
	 * 这里只能写 QM_hook_tramp_back 的数据槽，不能覆盖 +16 的 ldr/br。
	 */
	ret = QM_patch_kernel_text((unsigned long)QM_hook_tramp_back, &back,
				   sizeof(back));
	if (ret)
		return ret;

	memset(stub, 0, sizeof(stub));
	{
		u32 insn[2];
		insn[0] = 0x58000050u;	/* ldr x16, #8 */
		insn[1] = 0xd61f0200u;	/* br  x16 */
		memcpy(stub, insn, 8);
		memcpy(stub + 8, &shim, 8);
	}
	ret = inline_patch_code(target, stub, sizeof(stub));
	if (ret)
		return ret;
	{
		u8 back_bytes[16];

		memcpy(back_bytes, (const void *)target, sizeof(back_bytes));
		if (memcmp(back_bytes, stub, sizeof(stub))) {
			hook_log(PFX "内联回读校验失败, 撤销补丁\n");
			inline_patch_code(target, g_saved, sizeof(g_saved));
			return -EIO;
		}
	}

	for (i = 0; i < 4; i++)
		hook_log(PFX "saved[%d]=0x%lx\n", i, g_saved[i]);
	g_inline = true;
	g_engine = "inline";
	return 0;
}

static void inline_remove(void)
{
	if (!g_inline || !g_target)
		return;
	inline_patch_code(g_target, g_saved, sizeof(g_saved));
	g_inline = false;
}

/*
 * 表项处理函数：纯 C，不做任何汇编 literal 池重定位
 * （之前用 asm shim 会在模块重定位阶段报 overflow in relocation type 273）
 */
long QM_table_c(const struct pt_regs *regs)
{
	long ret;

	qm_hook_enter();
	if (READ_ONCE(g_on) && chan_allowed(regs))
		ret = chan_dispatch(regs);
	else if (QM_table_orig)
		ret = ((long (*)(const struct pt_regs *))QM_table_orig)(regs);
	else
		ret = -ENOSYS;
	qm_hook_exit();
	return ret;
}

static unsigned long g_sct_slot;   /* &sys_call_table[__NR_ioctl] */
static unsigned long g_sct_orig;

#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif

static int table_install(void)
{
	unsigned long sct;
	unsigned long slot;
	unsigned long shim = (unsigned long)QM_table_c;
	int r;

	sct = QM_kallsyms_lookup_name("sys_call_table");
	if (!sct) {
		hook_log(PFX "kallsyms 取不到 sys_call_table\n");
		return -ENOENT;
	}
	slot = sct + (unsigned long)__NR_ioctl * sizeof(unsigned long);
	g_sct_orig = *(unsigned long *)slot;
	if (!g_sct_orig) {
		hook_log(PFX "sys_call_table[%d] 为空, 放弃\n", __NR_ioctl);
		return -EIO;
	}
	QM_table_orig = g_sct_orig;

	r = inline_patch(slot, &shim, sizeof(shim));
	if (r) {
		hook_log(PFX "改写 sys_call_table 失败 %d\n", r);
		return r;
	}
	g_sct_slot = slot;
	return 0;
}

static void table_remove(void)
{
	if (!g_sct_slot || !g_sct_orig)
		return;
	inline_patch(g_sct_slot, &g_sct_orig, sizeof(g_sct_orig));
	g_sct_slot = 0;
}

static struct kretprobe g_krp;

/*
 * 注意：kretprobe 挂在 __arm64_sys_ioctl 上时，regs->regs[0] 是该函数的第一个
 * 入参（const struct pt_regs *uregs），不是 syscall 的 fd；必须再解一层。
 */
static struct pt_regs *hook_uregs(struct pt_regs *regs)
{
	struct pt_regs *ur = (struct pt_regs *)regs->regs[0];

	if (!ur || !user_mode(ur))
		return NULL;
	return ur;
}

static int krp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = hook_uregs(regs);
	u64 *slot = (u64 *)ri->data;
	int ret = 1;

	qm_hook_enter();
	*slot = 0;
	if (!READ_ONCE(g_on) || !ur)
		goto out;
	if (!chan_allowed(ur))
		goto out;
	*slot = (u64)(uintptr_t)ur;   /* 返回时会话里 regs[0] 已是返回值，必须提前存 */
	ret = 0;
out:
	qm_hook_exit();
	return ret;
}

static int krp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = (struct pt_regs *)(uintptr_t)(*(u64 *)ri->data);
	struct qm_hook_tw *tw;

	(void)regs;
	qm_hook_enter();
	if (!ur)
		goto out;
	tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		goto out;
	tw->ur = ur;
	tw->fd = (unsigned long)ur->regs[0];
	tw->arg = (unsigned long)ur->regs[1];
	if (QM_tw_submit(&tw->tw, qm_hook_tw_run) != 0)
		kfree(tw);
out:
	qm_hook_exit();
	return 0;
}

static int kprobe_install(void)
{
	static const char *const syms[] = {
		/* GKI(CFI) 的 sys_call_table 指向 .cfi_jt 跳板，优先挂它 */
		"__arm64_sys_ioctl.cfi_jt",
		"__arm64_sys_ioctl",
		"__se_sys_ioctl",
		"sys_ioctl",
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		int r;

		memset(&g_krp, 0, sizeof(g_krp));
		g_krp.kp.symbol_name = syms[i];
		g_krp.entry_handler = krp_entry;
		g_krp.handler = krp_ret;
		g_krp.maxactive = 32;
		g_krp.data_size = sizeof(u64);
		r = QM_register_kretprobe(&g_krp);
		if (r == 0) {
			g_engine = "kretprobe";
			strscpy(g_chan_engine, syms[i], sizeof(g_chan_engine));
			return 0;
		}
		g_krp.kp.addr = NULL;
	}
	return -ENOENT;
}

int QM_hook_install(void)
{
	unsigned long target;
	int tbl_ret = -9999, kp_ret = -9999;

	if (!READ_ONCE(chan_install)) {
		QM_hook_stage("hook-disabled");
		strscpy(g_chan_engine, "disabled(chan_install=0)", sizeof(g_chan_engine));
		return 0;
	}
	QM_hook_stage("hook-enter");
	strscpy(g_chan_engine, "enter", sizeof(g_chan_engine));
	QM_tw_init();
	chan_key_build();
	if (READ_ONCE(g_on)) {
		QM_hook_stage("hook-already-on");
		return 0;
	}

	/*
	 * 优先挂不带 pt_regs 包装层跳板的真实函数入口：.cfi_jt 是一个
	 * 条件跳转/分支桩，把它的前 4 条指令搬进跳板会破坏 PC 相对语义。
	 * 6.x 的 KCFI 内核本来也没有 .cfi_jt，放最后只为老 CFI 内核兜底。
	 */
	target = QM_kallsyms_lookup_name("__arm64_sys_ioctl");
	if (!target)
		target = QM_kallsyms_lookup_name("sys_ioctl");
	if (!target)
		target = QM_kallsyms_lookup_name("__arm64_sys_ioctl.cfi_jt");
	if (!target)
		target = QM_kallsyms_lookup_name("sys_ioctl");

	if (!target) {
		/* GKI 上 kallsyms_lookup_name 常常不可用：用一次性 kprobe 取地址 */
		static const char *const probe_syms[] = {
			"__arm64_sys_ioctl",
			"sys_ioctl",
			"__se_sys_ioctl",
			"__arm64_sys_ioctl.cfi_jt",
		};
		struct kprobe kp;
		int i;

		for (i = 0; i < ARRAY_SIZE(probe_syms); i++) {
			memset(&kp, 0, sizeof(kp));
			kp.symbol_name = probe_syms[i];
			if (QM_register_kprobe(&kp) == 0) {
				target = (unsigned long)kp.addr;
				QM_unregister_kprobe(&kp);
				hook_log(PFX "kprobe 取到 %s=%lx\n", probe_syms[i], target);
				break;
			}
		}
	}
	g_target = target;

	WRITE_ONCE(g_on, true);

	tbl_ret = -9999;
	kp_ret = -9999;
	if (hook_engine == 4 || hook_engine == 0) {
		if (rthook_install_ioctl() == 0) {
			g_engine = "rt";
			strscpy(g_chan_engine, rthook_engine_name(), sizeof(g_chan_engine));
			QM_hook_stage("rt-ok");
			return 0;
		}
		QM_hook_stage("rt-fail");
	}
	if (hook_engine == 3) {
		tbl_ret = table_install();
		if (tbl_ret == 0) {
			g_engine = "table";
			strscpy(g_chan_engine, "sys_call_table", sizeof(g_chan_engine));
			QM_hook_stage("table-ok");
			hook_log(PFX "表钩子就绪: sys_call_table[%d]\n", __NR_ioctl);
			return 0;
		}
		hook_log(PFX "表钩子失败 %d, 继续尝试内联/kprobe\n", tbl_ret);
		QM_hook_stage("table-fail");
	}
	if (hook_engine != 1 && hook_engine != 3 && target) {
		if (inline_install(target) == 0) {
			strscpy(g_chan_engine, "inline", sizeof(g_chan_engine));
			hook_log(PFX "内联 ioctl hook 就绪 (fd=0x%x)\n", QM_CHAN_FD);
			return 0;
		}
		if (!READ_ONCE(hook_kprobe_fb)) {
			hook_log(PFX "内联 hook 失败, 且未开启 kprobe 兜底(hook_kprobe_fb=1)\n");
			WRITE_ONCE(g_on, false);
			g_engine = "off";
			return -ENOENT;
		}
		hook_log(PFX "内联 hook 失败, 按 hook_kprobe_fb=1 回退 kretprobe(会掉帧)\n");
	}
	if (hook_engine != 2) {
		kp_ret = kprobe_install();
		if (kp_ret == 0) {
			hook_log(PFX "kretprobe(ioctl) 就绪 (fd=0x%x, sym=%s)\n",
				 QM_CHAN_FD, g_chan_engine);
			return 0;
		}
	}
	WRITE_ONCE(g_on, false);
	g_engine = "off";
	snprintf(g_chan_engine, sizeof(g_chan_engine), "off(tbl=%d,kp=%d,tgt=%d)",
		 tbl_ret, kp_ret, target ? 1 : 0);
	hook_log(PFX "通道全部失败 tbl=%d kp=%d\n", tbl_ret, kp_ret);
		QM_hook_stage("all-fail");
	/* 不再中止加载：让参数可读，便于现场定位 */
	return 0;
}

void QM_hook_remove(void)
{
	/*
	 * 不能再用 if (!g_on) return; 做早退：install 的每条失败分支都会把
	 * g_on 置 false（entry 还把失败吞成 0），于是卸载时会整段跳过清理，
	 * 留下已打补丁的内核 text / 已注册的 kretprobe → 卸载后取指崩溃。
	 * 各子清理函数自带状态守卫，重复调用是幂等的。
	 */
	WRITE_ONCE(g_on, false);
	synchronize_rcu();
	rthook_remove_ioctl();
	table_remove();
	inline_remove();
	if (g_krp.kp.addr) {
		QM_unregister_kretprobe(&g_krp);
		g_krp.kp.addr = NULL;
	}
	WRITE_ONCE(g_on, false);
	g_engine = "off";
	strscpy(g_chan_engine, "off", sizeof(g_chan_engine));
}

int QM_hook_state(void)
{
	return READ_ONCE(g_on) ? 1 : 0;
}

const char *QM_hook_engine(void)
{
	return g_engine;
}
