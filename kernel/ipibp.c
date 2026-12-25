#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/smp.h>
#include <linux/sched.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/atomic.h>
#include <linux/ptrace.h>
#include <linux/uio.h>
#include <linux/pid.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/sysreg.h>
#include <asm/ptrace.h>
#include "compat.h"
#include "comm.h"
#include "sym.h"
#include "ipibp.h"

#define PFX "[QM-ipibp] "
#define IPIBP_MDSCR_MDE		(1ULL << 13)
#define IPIBP_MDSCR_KDE		(1ULL << 15)
#define IPIBP_HWREG_MAX		16
#define IPIBP_TRACK_STACK_OFF	128
#define IPIBP_TRACK_SKIP_BYTES	8

#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET		0x4204
#endif
#ifndef PTRACE_SETREGSET
#define PTRACE_SETREGSET		0x4205
#endif
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK		0x402
#endif
#ifndef NT_ARM_HW_WATCH
#define NT_ARM_HW_WATCH		0x403
#endif

struct ipibp_hwdebug_reg {
	u64 addr;
	u32 ctrl;
	u32 pad;
};

struct ipibp_user_hwdebug_state {
	u32 dbg_info;
	u32 pad;
	struct ipibp_hwdebug_reg regs[IPIBP_HWREG_MAX];
};

/* 按目标 TID 保存“虚拟调试寄存器账本”，仅用于 ptrace 读写。 */
struct ipibp_pt_ledger {
	u32 used;
	pid_t tid;
	pid_t owner;
	struct ipibp_user_hwdebug_state br;
	struct ipibp_user_hwdebug_state wr;
};

#define IPIBP_PT_LEDGERS	64

struct ipibp_pt_work {
	u8 is_get;
	u8 is_set;
	u8 watch;
	u32 tid;
	u32 owner;
	void __user *ubuf;
	size_t len;
	struct ipibp_user_hwdebug_state orig;
};

static DEFINE_SPINLOCK(g_pt_lock);
static struct ipibp_pt_ledger g_pt_ledgers[IPIBP_PT_LEDGERS];
static bool g_pt_hook;
static bool ptrace_hide = true;
static int ipibp_hw_num(bool watch);

struct ipibp_tid_slot {
	u32 used;
	u32 tid;
	struct perf_event *ev;
	u64 addr;
	u32 ctl;
	bool on;
	atomic_t hits;
	u64 last_pc;
	u32 track_mode;
	u32 track_active;
	u32 track_val[3];
};

static struct ipibp_tid_slot g_tid_slots[IPIBP_MAX_POINTS];
static DEFINE_MUTEX(g_tid_lock);
module_param(ptrace_hide, bool, 0644);
MODULE_PARM_DESC(ptrace_hide,
		 "1=对 ptrace 虚拟化 NT_ARM_HW_BREAK/WATCH 调试寄存器(默认)");

struct ipibp_point {
	u64 addr;
	u32 ctl;
	bool on;
	atomic_t hits;
	u64 last_pc;
};

static struct ipibp_point g_pts[IPIBP_MAX_POINTS];
static struct kprobe g_dbg_kp;
static bool g_reg;
static bool g_ipibp_inited;

struct ipibp_wr {
	u32 idx;
	u64 val;
	int err;
};

static void ipibp_wr_on_cpu(void *info)
{
	struct ipibp_wr *w = info;
	u64 val = w->val;

	if (w->idx >= 64) {
		w->err = -EINVAL;
		return;
	}
	switch (w->idx) {
	case 0:
		asm volatile("msr dbgbvr0_el1, %0" :: "r"(val));
		break;
	case 1:
		asm volatile("msr dbgbvr1_el1, %0" :: "r"(val));
		break;
	case 2:
		asm volatile("msr dbgbvr2_el1, %0" :: "r"(val));
		break;
	case 3:
		asm volatile("msr dbgbvr3_el1, %0" :: "r"(val));
		break;
	case 4:
		asm volatile("msr dbgbvr4_el1, %0" :: "r"(val));
		break;
	case 5:
		asm volatile("msr dbgbvr5_el1, %0" :: "r"(val));
		break;
	case 6:
		asm volatile("msr dbgbvr6_el1, %0" :: "r"(val));
		break;
	case 7:
		asm volatile("msr dbgbvr7_el1, %0" :: "r"(val));
		break;
	case 8:
		asm volatile("msr dbgbvr8_el1, %0" :: "r"(val));
		break;
	case 9:
		asm volatile("msr dbgbvr9_el1, %0" :: "r"(val));
		break;
	case 10:
		asm volatile("msr dbgbvr10_el1, %0" :: "r"(val));
		break;
	case 11:
		asm volatile("msr dbgbvr11_el1, %0" :: "r"(val));
		break;
	case 12:
		asm volatile("msr dbgbvr12_el1, %0" :: "r"(val));
		break;
	case 13:
		asm volatile("msr dbgbvr13_el1, %0" :: "r"(val));
		break;
	case 14:
		asm volatile("msr dbgbvr14_el1, %0" :: "r"(val));
		break;
	case 15:
		asm volatile("msr dbgbvr15_el1, %0" :: "r"(val));
		break;
	case 16:
		asm volatile("msr dbgbcr0_el1, %0" :: "r"(val));
		break;
	case 17:
		asm volatile("msr dbgbcr1_el1, %0" :: "r"(val));
		break;
	case 18:
		asm volatile("msr dbgbcr2_el1, %0" :: "r"(val));
		break;
	case 19:
		asm volatile("msr dbgbcr3_el1, %0" :: "r"(val));
		break;
	case 20:
		asm volatile("msr dbgbcr4_el1, %0" :: "r"(val));
		break;
	case 21:
		asm volatile("msr dbgbcr5_el1, %0" :: "r"(val));
		break;
	case 22:
		asm volatile("msr dbgbcr6_el1, %0" :: "r"(val));
		break;
	case 23:
		asm volatile("msr dbgbcr7_el1, %0" :: "r"(val));
		break;
	case 24:
		asm volatile("msr dbgbcr8_el1, %0" :: "r"(val));
		break;
	case 25:
		asm volatile("msr dbgbcr9_el1, %0" :: "r"(val));
		break;
	case 26:
		asm volatile("msr dbgbcr10_el1, %0" :: "r"(val));
		break;
	case 27:
		asm volatile("msr dbgbcr11_el1, %0" :: "r"(val));
		break;
	case 28:
		asm volatile("msr dbgbcr12_el1, %0" :: "r"(val));
		break;
	case 29:
		asm volatile("msr dbgbcr13_el1, %0" :: "r"(val));
		break;
	case 30:
		asm volatile("msr dbgbcr14_el1, %0" :: "r"(val));
		break;
	case 31:
		asm volatile("msr dbgbcr15_el1, %0" :: "r"(val));
		break;
	case 32:
		asm volatile("msr dbgwvr0_el1, %0" :: "r"(val));
		break;
	case 33:
		asm volatile("msr dbgwvr1_el1, %0" :: "r"(val));
		break;
	case 34:
		asm volatile("msr dbgwvr2_el1, %0" :: "r"(val));
		break;
	case 35:
		asm volatile("msr dbgwvr3_el1, %0" :: "r"(val));
		break;
	case 36:
		asm volatile("msr dbgwvr4_el1, %0" :: "r"(val));
		break;
	case 37:
		asm volatile("msr dbgwvr5_el1, %0" :: "r"(val));
		break;
	case 38:
		asm volatile("msr dbgwvr6_el1, %0" :: "r"(val));
		break;
	case 39:
		asm volatile("msr dbgwvr7_el1, %0" :: "r"(val));
		break;
	case 40:
		asm volatile("msr dbgwvr8_el1, %0" :: "r"(val));
		break;
	case 41:
		asm volatile("msr dbgwvr9_el1, %0" :: "r"(val));
		break;
	case 42:
		asm volatile("msr dbgwvr10_el1, %0" :: "r"(val));
		break;
	case 43:
		asm volatile("msr dbgwvr11_el1, %0" :: "r"(val));
		break;
	case 44:
		asm volatile("msr dbgwvr12_el1, %0" :: "r"(val));
		break;
	case 45:
		asm volatile("msr dbgwvr13_el1, %0" :: "r"(val));
		break;
	case 46:
		asm volatile("msr dbgwvr14_el1, %0" :: "r"(val));
		break;
	case 47:
		asm volatile("msr dbgwvr15_el1, %0" :: "r"(val));
		break;
	case 48:
		asm volatile("msr dbgwcr0_el1, %0" :: "r"(val));
		break;
	case 49:
		asm volatile("msr dbgwcr1_el1, %0" :: "r"(val));
		break;
	case 50:
		asm volatile("msr dbgwcr2_el1, %0" :: "r"(val));
		break;
	case 51:
		asm volatile("msr dbgwcr3_el1, %0" :: "r"(val));
		break;
	case 52:
		asm volatile("msr dbgwcr4_el1, %0" :: "r"(val));
		break;
	case 53:
		asm volatile("msr dbgwcr5_el1, %0" :: "r"(val));
		break;
	case 54:
		asm volatile("msr dbgwcr6_el1, %0" :: "r"(val));
		break;
	case 55:
		asm volatile("msr dbgwcr7_el1, %0" :: "r"(val));
		break;
	case 56:
		asm volatile("msr dbgwcr8_el1, %0" :: "r"(val));
		break;
	case 57:
		asm volatile("msr dbgwcr9_el1, %0" :: "r"(val));
		break;
	case 58:
		asm volatile("msr dbgwcr10_el1, %0" :: "r"(val));
		break;
	case 59:
		asm volatile("msr dbgwcr11_el1, %0" :: "r"(val));
		break;
	case 60:
		asm volatile("msr dbgwcr12_el1, %0" :: "r"(val));
		break;
	case 61:
		asm volatile("msr dbgwcr13_el1, %0" :: "r"(val));
		break;
	case 62:
		asm volatile("msr dbgwcr14_el1, %0" :: "r"(val));
		break;
	case 63:
		asm volatile("msr dbgwcr15_el1, %0" :: "r"(val));
		break;	default:
		w->err = -EINVAL;
		break;
	}
	isb();
}

static u64 g_mdscr_saved[NR_CPUS];
static bool g_mdscr_saved_ok[NR_CPUS];

static void ipibp_prime_on_cpu(void *info)
{
	u64 mdscr;
	int cpu = smp_processor_id();
	(void)info;

	asm volatile("msr osdlr_el1, xzr" ::: "memory");
	asm volatile("msr oslar_el1, xzr" ::: "memory");
	isb();
	mdscr = read_sysreg(mdscr_el1);
	if (!g_mdscr_saved_ok[cpu]) {
		g_mdscr_saved[cpu] = mdscr;
		g_mdscr_saved_ok[cpu] = true;
	}
	mdscr |= IPIBP_MDSCR_MDE | IPIBP_MDSCR_KDE;
	write_sysreg(mdscr, mdscr_el1);
	isb();
}

static void ipibp_unprime_on_cpu(void *info)
{
	int cpu = smp_processor_id();
	(void)info;

	if (!g_mdscr_saved_ok[cpu])
		return;
	write_sysreg(g_mdscr_saved[cpu], mdscr_el1);
	isb();
	g_mdscr_saved_ok[cpu] = false;
}

static void ipibp_unprime_all(void)
{
	int cpu;

	for_each_online_cpu(cpu)
		smp_call_function_single(cpu, ipibp_unprime_on_cpu, NULL, 1);
}

static int ipibp_cpu_wr(int cpu, u32 idx, u64 val)
{
	struct ipibp_wr w = { .idx = idx, .val = val, .err = 0 };

	if (smp_call_function_single(cpu, ipibp_wr_on_cpu, &w, 1) != 0)
		return -EIO;
	return w.err;
}

static void ipibp_prime_all(void)
{
	int cpu;

	for_each_online_cpu(cpu)
		smp_call_function_single(cpu, ipibp_prime_on_cpu, NULL, 1);
}

static int ipibp_program(int slot, bool on)
{
	int cpu, ret = 0;

	if (slot < 0 || slot >= IPIBP_MAX_POINTS ||
	    slot >= ipibp_hw_num(false))
		return -EINVAL;
	for_each_online_cpu(cpu) {
		int r = ipibp_cpu_wr(cpu, IPIBP_IDX_BVR + slot, g_pts[slot].addr);

		if (!r)
			r = ipibp_cpu_wr(cpu, IPIBP_IDX_BCR + slot,
					 on ? (g_pts[slot].ctl | IPIBP_BCR_E) : 0);
		if (r)
			ret = r;
	}
	return ret;
}

static noinline int ipibp_dbg_pre(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long esr = read_sysreg(esr_el1);
	unsigned long pc = instruction_pointer(regs);
	int i;

	(void)kp;
	if (READ_ONCE(g_QM_unloading))
		return 0;
	if (((esr >> 26) & 0x3f) != 0x30 && ((esr >> 26) & 0x3f) != 0x34)
		return 0;
	if (!READ_ONCE(g_reg))
		return 0;

	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		if (!g_pts[i].on)
			continue;
		if (pc < g_pts[i].addr || pc > g_pts[i].addr + 8)
			continue;
		atomic_inc(&g_pts[i].hits);
		g_pts[i].last_pc = pc;
		break;
	}
	return 0;
}

static int ipibp_hw_num(bool watch)
{
	u64 id = read_sysreg(id_aa64dfr0_el1);
	int n = watch ? (((id >> 20) & 0xf) + 1) : (((id >> 12) & 0xf) + 1);

	if (n < 1)
		n = 1;
	if (n > IPIBP_HWREG_MAX)
		n = IPIBP_HWREG_MAX;
	return n;
}

static struct ipibp_pt_ledger *
ipibp_ledger_get_locked(pid_t tid, pid_t owner, bool create)
{
	struct ipibp_pt_ledger *l;
	int i, free_idx = -1;

	for (i = 0; i < IPIBP_PT_LEDGERS; i++) {
		l = &g_pt_ledgers[i];
		if (l->used && l->tid == tid) {
			if (owner && l->owner != owner) {
				memset(l, 0, sizeof(*l));
				l->used = 1;
				l->tid = tid;
				l->owner = owner;
			}
			return l;
		}
		if (!l->used && free_idx < 0)
			free_idx = i;
	}
	if (!create || free_idx < 0)
		return NULL;
	l = &g_pt_ledgers[free_idx];
	memset(l, 0, sizeof(*l));
	l->used = 1;
	l->tid = tid;
	l->owner = owner;
	return l;
}

void ipibp_ptrace_clear_all(void)
{
	unsigned long flags;

	spin_lock_irqsave(&g_pt_lock, flags);
	memset(g_pt_ledgers, 0, sizeof(g_pt_ledgers));
	spin_unlock_irqrestore(&g_pt_lock, flags);
}

static int ipibp_pt_count(const struct ipibp_user_hwdebug_state *st)
{
	int i, n = 0;

	for (i = 0; i < IPIBP_HWREG_MAX; i++)
		if (st->regs[i].addr)
			n++;
	return n;
}

/*
 * PUBGM/ACE 通过 ptrace(PTRACE_GETREGSET, tid, NT_ARM_HW_BREAK/WATCH)
 * 查“有没有人提前下硬件断点”，并提供 6 个占满、写 7 个触发 ENOSPC、
 * 写后读回一致等检查。这里给每个 TID 维护一套虚拟账本：
 *   - SET：先保存用户请求，再把用户缓冲清零交给内核，真实硬件断点不被改写；
 *   - GET：内核先填真实值，返回前用账本覆盖 dbg_regs[]，保留内核 dbg_info；
 *   - 写超过物理上限时返回 -ENOSPC，行为与原生内核一致；
 *   - perf_event_open 不拦截，反作弊自己的触发器测试继续走真实硬件。
 * QM 自己通过 IPIBP/其他路径下的硬件断点不会出现在账本里。
 */
static int ipibp_pt_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ipibp_pt_work *w = (struct ipibp_pt_work *)ri->data;
	struct pt_regs *ur;
	struct iovec iov;
	unsigned long request, note;
	long pid;
	size_t len;

	if (READ_ONCE(g_QM_unloading) || !READ_ONCE(g_reg))
		return 1;
	ur = (struct pt_regs *)regs->regs[0];
	if (!ur || !user_mode(ur))
		return 1;
	request = ur->regs[0];
	if (request != PTRACE_GETREGSET && request != PTRACE_SETREGSET)
		return 1;
	note = ur->regs[2];
	if (note != NT_ARM_HW_BREAK && note != NT_ARM_HW_WATCH)
		return 1;
	pid = (long)ur->regs[1];
	if (pid < 0 || !ur->regs[3])
		return 1;
	if (QM_copy_from_user_nofault(&iov, (void __user *)ur->regs[3],
				      sizeof(iov)))
		return 1;
	if (!iov.iov_base || iov.iov_len < 8)
		return 1;
	len = iov.iov_len;
	if (len > sizeof(struct ipibp_user_hwdebug_state))
		len = sizeof(struct ipibp_user_hwdebug_state);

	memset(w, 0, sizeof(*w));
	w->is_get = (request == PTRACE_GETREGSET);
	w->is_set = (request == PTRACE_SETREGSET);
	w->watch = (note == NT_ARM_HW_WATCH);
	w->ubuf = iov.iov_base;
	w->len = len;
	w->tid = pid ? (u32)pid : (u32)task_pid_vnr(current);
	w->owner = (u32)task_tgid_vnr(current);

	if (w->is_set) {
		struct ipibp_user_hwdebug_state zero;

		if (QM_copy_from_user_nofault(&w->orig, w->ubuf, w->len))
			return 1;
		memset(&zero, 0, sizeof(zero));
		/* 保留 dbg_info/pad，只清掉断点槽位，避免内核校验头字段 */
		zero.dbg_info = w->orig.dbg_info;
		zero.pad = w->orig.pad;
		if (QM_copy_to_user_nofault(w->ubuf, &zero, w->len))
			return 1;
	}
	return 0;
}

static int ipibp_pt_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ipibp_pt_work *w = (struct ipibp_pt_work *)ri->data;
	struct ipibp_hwdebug_reg fake[IPIBP_HWREG_MAX];
	struct ipibp_pt_ledger *l;
	struct ipibp_user_hwdebug_state *src;
	unsigned long flags;
	long ret;
	int count, max;
	size_t n;

	ret = (long)regs->regs[0];
	if (w->is_set && w->len)
		(void)QM_copy_to_user_nofault(w->ubuf, &w->orig, w->len);
	if (ret)
		return 0;

	if (w->is_get) {
		spin_lock_irqsave(&g_pt_lock, flags);
		l = ipibp_ledger_get_locked(w->tid, w->owner, true);
		if (!l) {
			spin_unlock_irqrestore(&g_pt_lock, flags);
			return 0;
		}
		src = w->watch ? &l->wr : &l->br;
		memcpy(fake, src->regs, sizeof(fake));
		spin_unlock_irqrestore(&g_pt_lock, flags);
		if (w->len > 8) {
			n = w->len - 8;
			if (n > sizeof(fake))
				n = sizeof(fake);
			(void)QM_copy_to_user_nofault((u8 __user *)w->ubuf + 8,
						     fake, n);
		}
		return 0;
	}

	if (w->is_set) {
		count = ipibp_pt_count(&w->orig);
		max = ipibp_hw_num(w->watch);
		if (count > max) {
			regs->regs[0] = (unsigned long)-ENOSPC;
			return 0;
		}
		spin_lock_irqsave(&g_pt_lock, flags);
		l = ipibp_ledger_get_locked(w->tid, w->owner, true);
		if (l) {
			src = w->watch ? &l->wr : &l->br;
			*src = w->orig;
		}
		spin_unlock_irqrestore(&g_pt_lock, flags);
	}
	return 0;
}

static struct kretprobe g_pt_krp = {
	.kp.symbol_name = "__arm64_sys_ptrace",
	.entry_handler = ipibp_pt_entry,
	.handler = ipibp_pt_ret,
	.data_size = sizeof(struct ipibp_pt_work),
	.maxactive = 64,
};

static struct task_struct *ipibp_get_task(u32 tid)
{
	struct pid *pid;
	struct task_struct *task;

	pid = QM_find_get_pid((pid_t)tid);
	if (!pid)
		return NULL;
	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	return task;
}

static int ipibp_tid_parse(u32 ctl, u64 addr, u32 *bp_type, u64 *bp_len)
{
	u32 type = (ctl & IPIBP_TYPE_MASK) >> IPIBP_TYPE_SHIFT;
	u32 code = (ctl & IPIBP_LEN_MASK) >> IPIBP_LEN_SHIFT;
	u64 len;

	switch (type) {
	case IPIBP_TYPE_X:
		*bp_type = HW_BREAKPOINT_X;
		*bp_len = HW_BREAKPOINT_LEN_4;
		return 0;
	case IPIBP_TYPE_R:
		*bp_type = HW_BREAKPOINT_R;
		break;
	case IPIBP_TYPE_W:
		*bp_type = HW_BREAKPOINT_W;
		break;
	case IPIBP_TYPE_RW:
		*bp_type = HW_BREAKPOINT_RW;
		break;
	default:
		return -EINVAL;
	}

	switch (code) {
	case IPIBP_LEN_1:
		len = HW_BREAKPOINT_LEN_1;
		break;
	case IPIBP_LEN_2:
		len = HW_BREAKPOINT_LEN_2;
		break;
	case IPIBP_LEN_4:
		len = HW_BREAKPOINT_LEN_4;
		break;
	case IPIBP_LEN_8:
		len = HW_BREAKPOINT_LEN_8;
		break;
	case IPIBP_LEN_DEFAULT:
		if (!(addr & 7))
			len = HW_BREAKPOINT_LEN_8;
		else if (!(addr & 3))
			len = HW_BREAKPOINT_LEN_4;
		else if (!(addr & 1))
			len = HW_BREAKPOINT_LEN_2;
		else
			len = HW_BREAKPOINT_LEN_1;
		break;
	default:
		return -EINVAL;
	}
	*bp_len = len;
	return 0;
}

/*
 * 未追踪帧：需要在跳过两条存储指令前，把目标线程原生的 S0/S1/S2
 * 写回它的栈。只读寄存器，不声明向量 clobber，避免编译器为了保存
 * 被破坏的 FP/SIMD 临时值而改动用户现场。独立 noinline。
 *
 * 5.4 的 full_emu=0 构建仍带 -mgeneral-regs-only，不能用完整模拟器的
 * 全局 FP 开关。两个小函数单独用函数级 target 打开 FP，仅放开读写
 * S0/S1/S2 所需的指令。
 */
static __attribute__((noinline, target("fp-armv8")))
void ipibp_tid_native_rot(u32 vals[3])
{
	u32 v0, v1, v2;

	asm volatile("fmov %w0, s0\n\t"
		     "fmov %w1, s1\n\t"
		     "fmov %w2, s2\n\t"
		     : "=r"(v0), "=r"(v1), "=r"(v2));
	vals[0] = v0;
	vals[1] = v1;
	vals[2] = v2;
}

/*
 * 目标指令后面的 bl 会在入口直接保存 S0-S2 作为浮点参数，
 * 因此追踪激活时除了写栈，还必须把 S0-S2 一起改成追踪值。
 * 只写低 32 位；其余 S 寄存器保持原值。
 */
static __attribute__((noinline, target("fp-armv8")))
void ipibp_tid_write_rot(const u32 vals[3])
{
	asm volatile("fmov s0, %w0\n\t"
		     "fmov s1, %w1\n\t"
		     "fmov s2, %w2\n\t"
		     :
		     : "r"(vals[0]), "r"(vals[1]), "r"(vals[2])
		     : "memory");
}

static void ipibp_tid_hit(struct perf_event *event,
			  struct perf_sample_data *data,
			  struct pt_regs *regs)
{
	struct ipibp_tid_slot *s =
		(struct ipibp_tid_slot *)event->overflow_handler_context;
	u64 pc;

	(void)data;
	if (!s || !regs)
		return;
	pc = instruction_pointer(regs);
	atomic_inc(&s->hits);
	WRITE_ONCE(s->last_pc, pc);

	if (!READ_ONCE(s->track_mode))
		return;

	{
		u64 dst;
		u32 vals[3];
		bool active = READ_ONCE(s->track_active) != 0;

		if (active) {
			vals[0] = READ_ONCE(s->track_val[0]);
			vals[1] = READ_ONCE(s->track_val[1]);
			vals[2] = READ_ONCE(s->track_val[2]);
		} else {
			ipibp_tid_native_rot(vals);
		}

		/*
		 * 追踪目标处是：
		 *   stp  s0, s1, [x29, #-128]
		 *   stur s2,     [x29, #-120]
		 * 两条指令只把三个旋转分量写到当前帧栈。把 12 字节直接写进去，
		 * 再把 PC 推进两条指令。这样就不需要单步执行断点，避免 arm64
		 * 自定义 perf overflow handler 在同一指令上反复重触发。
		 */
		dst = (u64)regs->regs[29] - IPIBP_TRACK_STACK_OFF;
		if (regs->regs[29] >= IPIBP_TRACK_STACK_OFF &&
		    access_ok((void __user *)(unsigned long)dst, sizeof(vals)))
			(void)QM_copy_to_user_nofault(
				(void __user *)(unsigned long)dst, vals,
				sizeof(vals));
		regs->pc = pc + IPIBP_TRACK_SKIP_BYTES;

		/*
		 * 目标后的 bl 会在入口把 S0-S2 作为浮点参数保存。
		 * 必须放在用户内存拷贝之后、返回用户态之前写。
		 */
		if (active)
			ipibp_tid_write_rot(vals);
	}
}

static void ipibp_tid_clear_locked(struct ipibp_tid_slot *s)
{
	if (s->ev) {
		QM_unregister_hw_breakpoint(s->ev);
		s->ev = NULL;
	}
	memset(s, 0, sizeof(*s));
}

static int ipibp_tid_register_locked(struct ipibp_tid_slot *s)
{
	struct perf_event_attr attr;
	struct perf_event *ev;
	struct task_struct *task;
	u32 bp_type;
	u64 bp_len;
	int r;

	if (!s->used || !s->tid)
		return -EINVAL;
	if (s->ev)
		return 0;
	r = ipibp_tid_parse(s->ctl, s->addr, &bp_type, &bp_len);
	if (r)
		return r;
	task = ipibp_get_task(s->tid);
	if (!task)
		return -ESRCH;
	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_BREAKPOINT;
	attr.size = sizeof(attr);
	attr.bp_type = bp_type;
	attr.bp_addr = s->addr;
	attr.bp_len = bp_len;
	attr.sample_period = 1;
	attr.wakeup_events = 1;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	ev = QM_register_user_hw_breakpoint(&attr, ipibp_tid_hit, s, task);
	put_task_struct(task);
	if (IS_ERR(ev))
		return PTR_ERR(ev);
	s->ev = ev;
	s->on = true;
	return 0;
}

static int ipibp_tid_set(struct ipibp_req *req)
{
	struct ipibp_tid_slot *s;
	u32 bp_type;
	u64 bp_len;
	int r;

	r = ipibp_tid_parse(req->ctl, req->addr, &bp_type, &bp_len);
	if (r)
		return r;
	(void)bp_len;
	if (req->slot >= IPIBP_MAX_POINTS ||
	    req->slot >= ipibp_hw_num(bp_type != HW_BREAKPOINT_X))
		return -EINVAL;
	mutex_lock(&g_tid_lock);
	s = &g_tid_slots[req->slot];
	if (s->used)
		ipibp_tid_clear_locked(s);
	s->used = 1;
	s->tid = req->rsv;
	s->addr = req->addr;
	s->ctl = req->ctl;
	s->ev = NULL;
	s->on = false;
	atomic_set(&s->hits, 0);
	s->last_pc = 0;
	r = ipibp_tid_register_locked(s);
	if (r) {
		memset(s, 0, sizeof(*s));
		mutex_unlock(&g_tid_lock);
		return r;
	}
	mutex_unlock(&g_tid_lock);
	return 0;
}

static int ipibp_tid_enable(struct ipibp_req *req)
{
	struct ipibp_tid_slot *s;
	int r;

	if (req->slot >= IPIBP_MAX_POINTS)
		return -EINVAL;
	mutex_lock(&g_tid_lock);
	s = &g_tid_slots[req->slot];
	if (!s->used || s->tid != req->rsv)
		r = -ENOENT;
	else
		r = ipibp_tid_register_locked(s);
	mutex_unlock(&g_tid_lock);
	return r;
}

static int ipibp_tid_disable(struct ipibp_req *req)
{
	struct ipibp_tid_slot *s;

	if (req->slot >= IPIBP_MAX_POINTS)
		return -EINVAL;
	mutex_lock(&g_tid_lock);
	s = &g_tid_slots[req->slot];
	if (!s->used || s->tid != req->rsv) {
		mutex_unlock(&g_tid_lock);
		return -ENOENT;
	}
	if (s->ev) {
		QM_unregister_hw_breakpoint(s->ev);
		s->ev = NULL;
	}
	s->on = false;
	mutex_unlock(&g_tid_lock);
	return 0;
}

static int ipibp_tid_clear(struct ipibp_req *req)
{
	int i;

	mutex_lock(&g_tid_lock);
	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		if (g_tid_slots[i].used && g_tid_slots[i].tid == req->rsv)
			ipibp_tid_clear_locked(&g_tid_slots[i]);
	}
	mutex_unlock(&g_tid_lock);
	return 0;
}

static int ipibp_tid_query(struct ipibp_req *req, void __user *uarg)
{
	struct ipibp_stat st;
	int i;

	memset(&st, 0, sizeof(st));
	st.online = num_online_cpus();
	mutex_lock(&g_tid_lock);
	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		struct ipibp_tid_slot *s = &g_tid_slots[i];

		if (!s->used || s->tid != req->rsv)
			continue;
		st.cnt++;
		st.hits[i] = (u64)atomic_read(&s->hits);
		st.pc[i] = READ_ONCE(s->last_pc);
		st.enable[i] = (s->ev && s->on) ? 1 : 0;
	}
	mutex_unlock(&g_tid_lock);
	if (copy_to_user(uarg, &st, sizeof(st)))
		return -EFAULT;
	return 0;
}

void ipibp_tid_clear_all(void)
{
	int i;

	mutex_lock(&g_tid_lock);
	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		if (g_tid_slots[i].used)
			ipibp_tid_clear_locked(&g_tid_slots[i]);
	}
	mutex_unlock(&g_tid_lock);
}

static int ipibp_tid_track_set(struct ipibp_req *req)
{
	struct ipibp_tid_slot *s;
	u32 vals[3];
	u32 type;
	int r = 0;

	if (req->slot >= IPIBP_MAX_POINTS)
		return -EINVAL;
	if (!req->addr)
		return -EINVAL;
	if (copy_from_user(vals, (void __user *)(unsigned long)req->addr,
			   sizeof(vals)))
		return -EFAULT;

	mutex_lock(&g_tid_lock);
	s = &g_tid_slots[req->slot];
	if (!s->used || s->tid != req->rsv) {
		r = -ENOENT;
		goto out;
	}
	type = (s->ctl & IPIBP_TYPE_MASK) >> IPIBP_TYPE_SHIFT;
	if (type != IPIBP_TYPE_X) {
		r = -EINVAL;
		goto out;
	}
	s->track_val[0] = vals[0];
	s->track_val[1] = vals[1];
	s->track_val[2] = vals[2];
	WRITE_ONCE(s->track_active, req->ctl ? 1U : 0U);
	WRITE_ONCE(s->track_mode, 1U);
out:
	mutex_unlock(&g_tid_lock);
	return r;
}

static long ipibp_tid_control(struct ipibp_req *req, void __user *uarg)
{
	switch (req->action) {
	case IPIBP_ACT_SET:
		return ipibp_tid_set(req);
	case IPIBP_ACT_ENABLE:
		return ipibp_tid_enable(req);
	case IPIBP_ACT_DISABLE:
		return ipibp_tid_disable(req);
	case IPIBP_ACT_CLEAR:
		return ipibp_tid_clear(req);
	case IPIBP_ACT_QUERY:
		return ipibp_tid_query(req, uarg);
	case IPIBP_ACT_TRACK:
		return ipibp_tid_track_set(req);
	default:
		return -EINVAL;
	}
}

long ipibp_control(void __user *uarg)
{
	struct ipibp_req req;
	struct ipibp_stat st;
	int i;

	if (!uarg)
		return -EINVAL;
	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (req.action == IPIBP_ACT_TRACK_INFO)
		return (long)IPIBP_TRACK_MAGIC;
	if (req.rsv)
		return ipibp_tid_control(&req, uarg);

	switch (req.action) {
	case IPIBP_ACT_SET:
		if (req.ctl & (IPIBP_TYPE_MASK | IPIBP_LEN_MASK))
			return -EINVAL;
		if (req.slot >= IPIBP_MAX_POINTS ||
		    req.slot >= ipibp_hw_num(false))
			return -EINVAL;
		g_pts[req.slot].addr = req.addr;
		g_pts[req.slot].ctl = req.ctl ? req.ctl : IPIBP_BCR_PMC;
		g_pts[req.slot].on = true;
		atomic_set(&g_pts[req.slot].hits, 0);
		ipibp_prime_all();
		return ipibp_program(req.slot, true);
	case IPIBP_ACT_ENABLE:
		if (req.slot >= IPIBP_MAX_POINTS ||
		    req.slot >= ipibp_hw_num(false))
			return -EINVAL;
		g_pts[req.slot].on = true;
		ipibp_prime_all();
		return ipibp_program(req.slot, true);
	case IPIBP_ACT_DISABLE:
		if (req.slot >= IPIBP_MAX_POINTS ||
		    req.slot >= ipibp_hw_num(false))
			return -EINVAL;
		g_pts[req.slot].on = false;
		return ipibp_program(req.slot, false);
	case IPIBP_ACT_CLEAR:
		for (i = 0; i < IPIBP_MAX_POINTS; i++) {
			g_pts[i].on = false;
			g_pts[i].addr = 0;
			(void)ipibp_program(i, false);
		}
		ipibp_tid_clear_all();
		return 0;
	case IPIBP_ACT_QUERY:
		memset(&st, 0, sizeof(st));
		st.online = num_online_cpus();
		for (i = 0; i < IPIBP_MAX_POINTS; i++) {
			if (!g_pts[i].addr)
				continue;
			st.cnt++;
			st.hits[i] = (u64)atomic_read(&g_pts[i].hits);
			st.pc[i] = g_pts[i].last_pc;
			st.enable[i] = g_pts[i].on ? 1 : 0;
		}
		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	default:
		return -EINVAL;
	}
}

int ipibp_init(void)
{
	memset(&g_pts, 0, sizeof(g_pts));
	memset(g_pt_ledgers, 0, sizeof(g_pt_ledgers));
	memset(g_tid_slots, 0, sizeof(g_tid_slots));

	memset(&g_dbg_kp, 0, sizeof(g_dbg_kp));
	g_dbg_kp.symbol_name = "do_debug_exception";
	g_dbg_kp.pre_handler = ipibp_dbg_pre;
	if (QM_register_kprobe(&g_dbg_kp) != 0) {
		pr_warn(PFX "do_debug_exception 挂不上, 命中将无法记录\n");
		g_dbg_kp.addr = NULL;
	}
	if (ptrace_hide) {
		int r = QM_register_kretprobe(&g_pt_krp);

		if (r)
			pr_warn(PFX "ptrace hwbp hide kretprobe failed: %d\n", r);
		else
			g_pt_hook = true;
	}
	WRITE_ONCE(g_reg, true);
	g_ipibp_inited = true;
	pr_info(PFX "IPI 断点就绪, cpu=%d hwbp_hide=%d/%d\n",
		num_online_cpus(), (int)ptrace_hide, (int)g_pt_hook);
	return 0;
}

void ipibp_exit(void)
{
	int i;

	if (!g_ipibp_inited)
		return;
	g_ipibp_inited = false;
	WRITE_ONCE(g_reg, false);
	if (g_pt_hook) {
		QM_unregister_kretprobe(&g_pt_krp);
		g_pt_hook = false;
	}
	ipibp_ptrace_clear_all();
	ipibp_tid_clear_all();
	if (g_dbg_kp.addr) {
		QM_unregister_kprobe(&g_dbg_kp);
		g_dbg_kp.addr = NULL;
	}
	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		g_pts[i].on = false;
		(void)ipibp_program(i, false);
	}
	ipibp_unprime_all();
	pr_info(PFX "已清理（断点寄存器与 MDSCR 全部还原）\n");
}
