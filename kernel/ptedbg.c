#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <asm/sysreg.h>
#include <asm/esr.h>
#include <asm/ptrace.h>
#include <linux/version.h>

#ifndef ESR_ELx_FSC_LEVEL
#define ESR_ELx_FSC_LEVEL 0x3
#endif

#include "ptedbg.h"
#include "memory.h"
#include "resolve.h"
#include "sym.h"
#ifdef QM_USE_FULL_EMULATOR
#include "ext/arm64_reg.h"
#include "ext/arm64_emulate/emulate_inst.h"
#include "sym.h"
#endif

/*
 * PTE 断点（参考 lsnbm/Linux-android-arm64 的 arm64_ptedbg 生命周期）
 *
 * 只支持执行断点（QM_PT_X）：把目标页的 UXN 置位，EL0 取指时进入
 * EL0 同步异常入口，用 ARM64 软件模拟器把本页指令成批重放，再把 UXN
 * 保留下来。PTE 无法区分 EL0 的“读”和“写”：写保护会把 EL1 模拟器
 * 自己的 store 也一起拦住，而读保护必须清 PTE_USER、连正常访存和
 * 非特权 LDTR/STTR 都改变语义。因此读/写断点明确返回 -EOPNOTSUPP，
 * 由硬件断点接口（IPIBP）承担，不再静默安装一个错误的 PTE。
 *
 * 控制路径用 g_pt_ctl_lock 串行，异常路径只做自旋查找和全局使用计数，
 * 不拿 mutex、不睡眠。卸载/删除先恢复 PTE，再取消使用计数排空，最后
 * 才拆页表 pin、mm 引用和任务引用。
 */
#define PT_BATCH_LIMIT	4096u
#define PT_TRACK_REGS	3

struct QM_pt_slot {
	struct QM_pt_stat st;
	struct mm_struct *mm;
	struct QM_pte_pin pin;
	pteval_t orig;
	struct task_struct *task;
	u64 track_va;
	u64 track_val[PT_TRACK_REGS];
	u32 track_mask;
	u32 track_lr_delta;
	u32 track_post_insns;
	u8  track_active;
	u8  armed;
};

static struct QM_pt_slot g_pt[QM_PT_MAX];
static DEFINE_SPINLOCK(g_pt_lock);
static DEFINE_MUTEX(g_pt_ctl_lock);
static DECLARE_WAIT_QUEUE_HEAD(g_pt_wq);
static atomic_t g_pt_users = ATOMIC_INIT(0);
static struct kprobe g_sync_kp;
static int g_pt_on;

static void pt_get_ctx(void)
{
	atomic_inc(&g_pt_users);
}

static void pt_put_ctx(void)
{
	if (atomic_dec_and_test(&g_pt_users))
		wake_up_all(&g_pt_wq);
}

static void pt_mark_unarmed(struct QM_pt_slot *s)
{
	unsigned long flags;

	spin_lock_irqsave(&g_pt_lock, flags);
	s->armed = 0;
	spin_unlock_irqrestore(&g_pt_lock, flags);
}

static struct QM_pt_slot *pt_find_locked(struct mm_struct *mm, u64 va)
{
	int i;

	for (i = 0; i < QM_PT_MAX; i++) {
		struct QM_pt_slot *s = &g_pt[i];

		if (!s->st.used || s->mm != mm)
			continue;
		if (va >= s->st.va && va - s->st.va < s->st.len)
			return s;
	}
	return NULL;
}

/*
 * 依赖当前线程的异常现场：x0 = struct pt_regs*（el0 同步异常唯一参数）。
 * 这里只允许拿短自旋锁；模拟器、kmalloc(GFP_ATOMIC) 和 FP/SIMD 重放都在
 * 锁外执行。g_pt_users 在入口先加，删除路径必须等它归零后才能清槽。
 */
static int pt_sync_handler(struct kprobe *kp, struct pt_regs *kregs)
{
#ifdef QM_USE_FULL_EMULATOR
	struct pt_regs *regs = (struct pt_regs *)kregs->regs[0];
	struct mm_struct *mm = current->mm;
	struct QM_pt_slot *s;
	struct fp_regs *fp;
	unsigned long flags;
	u64 esr, pc;
	u32 ec, fsc, n;
	bool batch_ok = true;
	u64 track_va = 0;
	u64 track_val[PT_TRACK_REGS] = {0};
	u32 track_mask = 0;
	u32 track_lr_delta = 0;
	u32 track_post_insns = 0;
	bool track_active = false;
	bool target_hit = false;
	bool target_seen = false;
	bool target_error = false;
	bool lr_mismatch = false;
	u64 target_lr = 0;
	u32 post_i;
	int i;

	(void)kp;
	pt_get_ctx();

	if (!regs || !mm)
		goto out;

	esr = read_sysreg(esr_el1);
	ec = (u32)(esr >> ESR_ELx_EC_SHIFT) & 0x3f;
	fsc = (u32)(esr & ESR_ELx_FSC);

	if (ec != ESR_ELx_EC_IABT_LOW)
		goto out;
	if (fsc != (ESR_ELx_FSC_PERM | ESR_ELx_FSC_LEVEL))
		goto out;

	pc = regs->pc;
	spin_lock_irqsave(&g_pt_lock, flags);
	s = pt_find_locked(mm, pc);
	if (s) {
		s->st.hits++;
		s->st.last_pc = pc;
		s->st.last_x0 = regs->regs[0];
		if (s->track_active) {
			track_active = true;
			track_va = s->track_va;
			track_mask = s->track_mask;
			track_lr_delta = s->track_lr_delta;
			track_post_insns = s->track_post_insns;
			for (i = 0; i < PT_TRACK_REGS; i++)
				track_val[i] = s->track_val[i];
		}
	}
	spin_unlock_irqrestore(&g_pt_lock, flags);

	if (!s)
		goto out;

	fp = kmalloc(sizeof(*fp), GFP_ATOMIC);
	if (!fp) {
		/* 无法在异常上下文分配模拟器现场：先恢复原 PTE，交回原生处理 */
		if (s->pin.valid)
			QM_pte_pin_write(&s->pin, (unsigned long)s->st.va,
					 ~(pteval_t)0, s->orig);
		pt_mark_unarmed(s);
		goto out;
	}
	read_all_q_regs(fp);

	{
		u64 page_start = s->st.va & PAGE_MASK;
		u64 page_end = page_start + PAGE_SIZE;

		for (n = 0; n < PT_BATCH_LIMIT; n++) {
			if (regs->pc < page_start || regs->pc >= page_end)
				break;
			/*
			 * 目标函数 G 被多个调用点复用；设置 lr_delta 时只有
			 * 调用者返回地址匹配的那一次调用才覆盖返回值。其它
			 * 调用继续正常模拟，页表保持武装，等待同一轮里的目标
			 * 调用。
			 */
			if (track_active && regs->pc == track_va) {
				target_seen = true;
				target_lr = regs->regs[30];
			}
			if (target_seen && regs->pc == track_va &&
			    (!track_lr_delta ||
			     target_lr == track_va + (u64)track_lr_delta)) {
				for (i = 0; i < PT_TRACK_REGS; i++) {
					if (track_mask & (1u << i))
						fp->q[i] = (__uint128_t)track_val[i];
				}
				/*
				 * 先执行目标指令；再按 helper 的 post_insns 继续
				 * 模拟调用者紧随其后的指令。G 路径上调用者会
				 * 立刻把 S0-S2 写栈，这里在模拟器内完成写栈，
				 * 不依赖 FP 寄存器跨异常返回后的持久性。
				 */
				if (!emulate_inst(regs, fp, 0)) {
					target_error = true;
					batch_ok = false;
					break;
				}
				for (post_i = 0; post_i < track_post_insns; post_i++) {
					if (!emulate_inst(regs, fp, 0)) {
						target_error = true;
						batch_ok = false;
						break;
					}
				}
				if (!batch_ok)
					break;
				target_hit = true;
				break;
			}
			if (target_seen && regs->pc == track_va)
				lr_mismatch = true;
			if (!emulate_inst(regs, fp, 0)) {
				batch_ok = false;
				break;
			}
		}
	}
	write_all_q_regs(fp);
	kfree(fp);

	if (target_seen) {
		spin_lock_irqsave(&g_pt_lock, flags);
		if (target_hit)
			s->st.target_hits++;
		else if (lr_mismatch)
			s->st.lr_mismatches++;
		else if (target_error)
			s->st.target_errors++;
		s->st.last_target_lr = target_lr;
		spin_unlock_irqrestore(&g_pt_lock, flags);
	}

	if (target_hit) {
		if (s->pin.valid)
			QM_pte_pin_write(&s->pin, (unsigned long)s->st.va,
					 ~(pteval_t)0, s->orig);
		pt_mark_unarmed(s);
		pt_put_ctx();
		return 1;
	}

	if (!batch_ok) {
		/*
		 * 当前指令原生重试：先恢复原始 PTE，再交回原来的
		 * EL0 异常处理。不能直接 return 1，否则 PC 未推进会死循环。
		 */
		if (s->pin.valid)
			QM_pte_pin_write(&s->pin, (unsigned long)s->st.va,
					 ~(pteval_t)0, s->orig);
		pt_mark_unarmed(s);
		goto out;
	}

	pt_put_ctx();
	return 1;

out:
	pt_put_ctx();
	return 0;
#else
	(void)kp;
	(void)kregs;
	return 0;
#endif
}

/* 删除一个槽；调用方必须持有 g_pt_ctl_lock。 */
static void pt_del_locked(struct QM_pt_slot *s)
{
	unsigned long flags;

	if (!s || !s->st.used)
		return;

	/*
	 * 先将 PTE 恢复为原始权限，再标记 used=0：目标后续访存不再触发
	 * 权限异常，同时已有的异常处理仍可凭 g_pt_users 继续使用这个槽。
	 */
	if (s->pin.valid)
		QM_pte_pin_write(&s->pin, (unsigned long)s->st.va,
				 ~(pteval_t)0, s->orig);

	spin_lock_irqsave(&g_pt_lock, flags);
	s->st.used = 0;
	spin_unlock_irqrestore(&g_pt_lock, flags);

	/* 等所有进入 EL0 异常入口的处理路径退出。 */
	wait_event(g_pt_wq, atomic_read(&g_pt_users) == 0);

	QM_pte_unpin(&s->pin);
	if (s->mm) {
		mmput(s->mm);
		s->mm = NULL;
	}
	if (s->task) {
		QM_put_task(s->task);
		s->task = NULL;
	}

	spin_lock_irqsave(&g_pt_lock, flags);
	memset(s, 0, sizeof(*s));
	spin_unlock_irqrestore(&g_pt_lock, flags);
}

int QM_pt_track_set(pid_t tgid, u64 va, u32 active, u32 freg_mask,
		    const u64 vals[PT_TRACK_REGS], u32 lr_delta,
		    u32 post_insns)
{
	struct QM_pt_slot *s = NULL;
	unsigned long flags;
	bool arm = false, disarm = false;
	int i, j;

	if (!vals || (va & 3) || (freg_mask & ~0x7u) || post_insns > 32u)
		return -EINVAL;

	mutex_lock(&g_pt_ctl_lock);
	spin_lock_irqsave(&g_pt_lock, flags);
	for (i = 0; i < QM_PT_MAX; i++) {
		struct QM_pt_slot *c = &g_pt[i];

		if (!c->st.used || c->st.tgid != tgid)
			continue;
		if (va < c->st.va || va - c->st.va >= c->st.len)
			continue;
		c->track_va = va;
		c->track_mask = freg_mask & 0x7u;
		c->track_active = active ? 1 : 0;
		c->track_lr_delta = lr_delta;
		c->track_post_insns = post_insns;
		for (j = 0; j < PT_TRACK_REGS; j++)
			c->track_val[j] = vals[j];
		if (c->track_active) {
			if (!c->armed) {
				c->armed = 1;
				arm = true;
			}
		} else if (c->armed) {
			c->armed = 0;
			disarm = true;
		}
		s = c;
		break;
	}
	spin_unlock_irqrestore(&g_pt_lock, flags);
	if (s) {
		if (arm && s->pin.valid)
			QM_pte_pin_write(&s->pin, (unsigned long)s->st.va,
					 (pteval_t)PTE_UXN, (pteval_t)PTE_UXN);
		else if (disarm && s->pin.valid)
			QM_pte_pin_write(&s->pin, (unsigned long)s->st.va,
					 ~(pteval_t)0, s->orig);
	}
	mutex_unlock(&g_pt_ctl_lock);

	return s ? 0 : -ENOENT;
}

int QM_pt_add(pid_t tgid, u64 va, u64 len, u32 kind)
{
#ifndef QM_USE_FULL_EMULATOR
	return -EOPNOTSUPP;
#else
	struct QM_pt_slot *s = NULL;
	struct task_struct *task = NULL;
	struct mm_struct *mm;
	unsigned long flags;
	int i, r;

	if (!len || !kind)
		return -EINVAL;
	if (len > PAGE_SIZE)
		return -EINVAL;
	/*
	 * 读/写断点无法用 PTE 安全实现：写保护会拦住 EL1 模拟器的
	 * store，读保护必须清 PTE_USER 并改变 LDTR/STTR 语义。这里
	 * 明确拒绝，数据断点请走 IPIBP 硬件断点。
	 */
	if (kind != QM_PT_X)
		return -EOPNOTSUPP;
	if ((va & (PAGE_SIZE - 1)) + len > PAGE_SIZE)
		return -EINVAL;
	if (va + len < va)
		return -EINVAL;

	mm = QM_get_mm_by_tgid(tgid, &task);
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_pt_ctl_lock);
	spin_lock_irqsave(&g_pt_lock, flags);
	for (i = 0; i < QM_PT_MAX; i++) {
		if (!g_pt[i].st.used) {
			s = &g_pt[i];
			break;
		}
	}
	spin_unlock_irqrestore(&g_pt_lock, flags);
	if (!s) {
		r = -ENOSPC;
		goto out;
	}

	r = QM_pte_pin(mm, (unsigned long)va, &s->pin);
	if (r)
		goto out;
	s->orig = QM_pte_pin_get(&s->pin);

	spin_lock_irqsave(&g_pt_lock, flags);
	s->mm = mm;
	s->task = task;
	s->st.used = 1;
	s->st.tgid = tgid;
	s->st.va = va;
	s->st.len = len;
	s->st.kind = kind;
	s->st.hits = 0;
	s->st.last_pc = 0;
	s->st.last_x0 = 0;
	s->track_va = 0;
	s->track_mask = 0;
	s->track_active = 0;
	s->armed = 1;
	memset(s->track_val, 0, sizeof(s->track_val));
	spin_unlock_irqrestore(&g_pt_lock, flags);

	/* 发布槽位后才收紧权限；异常路径看到的一定是完整配置。 */
	QM_pte_pin_write(&s->pin, (unsigned long)va,
			 (pteval_t)PTE_UXN, (pteval_t)PTE_UXN);
	mm = NULL;
	task = NULL;
	r = 0;

out:
	mutex_unlock(&g_pt_ctl_lock);
	if (mm)
		mmput(mm);
	if (task)
		QM_put_task(task);
	return r;
#endif
}

int QM_pt_del(pid_t tgid, u64 va)
{
	struct QM_pt_slot *s = NULL;
	unsigned long flags;
	int i, r = -ENOENT;

	mutex_lock(&g_pt_ctl_lock);
	spin_lock_irqsave(&g_pt_lock, flags);
	for (i = 0; i < QM_PT_MAX; i++) {
		struct QM_pt_slot *c = &g_pt[i];

		if (c->st.used && c->st.tgid == tgid &&
		    va >= c->st.va && va - c->st.va < c->st.len) {
			s = c;
			break;
		}
	}
	spin_unlock_irqrestore(&g_pt_lock, flags);
	if (s) {
		pt_del_locked(s);
		r = 0;
	}
	mutex_unlock(&g_pt_ctl_lock);
	return r;
}

int QM_pt_release_tgid(pid_t tgid)
{
	int i, n = 0;

	if (tgid <= 0)
		return 0;

	mutex_lock(&g_pt_ctl_lock);
	for (i = 0; i < QM_PT_MAX; i++) {
		if (g_pt[i].st.used && g_pt[i].st.tgid == tgid) {
			pt_del_locked(&g_pt[i]);
			n++;
		}
	}
	mutex_unlock(&g_pt_ctl_lock);
	return n;
}

void QM_pt_clear(void)
{
	int i;

	mutex_lock(&g_pt_ctl_lock);
	for (i = 0; i < QM_PT_MAX; i++) {
		if (g_pt[i].st.used)
			pt_del_locked(&g_pt[i]);
	}
	mutex_unlock(&g_pt_ctl_lock);
}

int QM_pt_query(struct QM_pt_stat *out, int max)
{
	unsigned long flags;
	int i, n = 0;

	if (!out)
		return -EINVAL;

	spin_lock_irqsave(&g_pt_lock, flags);
	for (i = 0; i < QM_PT_MAX && n < max; i++) {
		if (!g_pt[i].st.used)
			continue;
		out[n] = g_pt[i].st;
		out[n].armed = g_pt[i].armed;
		n++;
	}
	spin_unlock_irqrestore(&g_pt_lock, flags);
	return n;
}

int QM_pt_init(void)
{
#ifdef QM_USE_FULL_EMULATOR
	static const char *const syms[] = {
		"el0t_64_sync_handler", "el0_sync_handler",
		"el0t_32_sync_handler", "el0_sync",
	};
	unsigned long a;

	a = QM_resolve_sym_each(syms, ARRAY_SIZE(syms));

	memset(&g_sync_kp, 0, sizeof(g_sync_kp));
	g_sync_kp.pre_handler = pt_sync_handler;
	if (a)
		g_sync_kp.addr = (kprobe_opcode_t *)a;
	else
		g_sync_kp.symbol_name = "el0t_64_sync_handler";

	if (QM_register_kprobe(&g_sync_kp)) {
		pr_info("QM-ptedbg: EL0 同步异常入口挂不上，执行断点不可用\n");
		return -ENOENT;
	}
	g_pt_on = 1;
	pr_info("QM-ptedbg: 就绪（UXN 执行断点 + 模拟器重放）\n");
	return 0;
#else
	pr_info("QM-ptedbg: 未启用完整模拟器，执行断点不可用\n");
	return -EOPNOTSUPP;
#endif
}

void QM_pt_exit(void)
{
	int i;

	if (!g_pt_on)
		return;

	/* 先摘异常入口，再恢复 PTE、等使用计数排空并清槽。 */
	QM_unregister_kprobe(&g_sync_kp);
	g_pt_on = 0;

	mutex_lock(&g_pt_ctl_lock);
	for (i = 0; i < QM_PT_MAX; i++) {
		if (g_pt[i].st.used)
			pt_del_locked(&g_pt[i]);
	}
	mutex_unlock(&g_pt_ctl_lock);
}
