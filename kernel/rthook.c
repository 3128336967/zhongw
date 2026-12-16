#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/version.h>
#include <asm/ptrace.h>

#include "memory.h"
#include "sym.h"
#include "comm.h"
#include "hookch.h"
#include "rthook.h"

/*
 * rt 跳板引擎开关：该引擎的透传路径还没补 trampoline（详见
 * rthook_install_ioctl() 的注释），装上去会让普通 ioctl 无限递归或丢 prologue，
 * 所以默认关闭，装也只会返回 -ENOENT，让上层回退到内联 / kretprobe。
 */
static int rt_hook_enable;
module_param_named(rt_hook, rt_hook_enable, int, 0644);
MODULE_PARM_DESC(rt_hook, "1=启用 rt 跳板引擎(实验, 透传未完成) 0=关闭(默认)");

/*
 * CFI 兼容：内核的跨模块间接调用会走 mod->cfi_check
 * （cfi_init(): mod->cfi_check = find_kallsyms_symbol_value(mod, "__cfi_check")）。
 * 未启用 CFI 编译的模块没有这个符号，内核就会拿到 NULL / 类型不匹配 → BUG。
 * 这里提供宽松实现：校验一律放行（等价 RT 的 bypass_cfi）。
 */
#if !IS_ENABLED(CONFIG_CFI_CLANG)
int __cfi_check(u64 typeid, void *addr, void *diag)
{
	(void)typeid; (void)addr; (void)diag;
	return 0;
}
void __cfi_check_fail(void *addr) { (void)addr; }
void __cfi_slowpath(u64 typeid, void *addr)
{
	(void)typeid; (void)addr;
}
#endif


#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif

/*
 * 与 RT 一致的 fd 编码：fd = 基址 + 操作码低 8 位
 * 基址照旧用 0x5A0，避开 RT 的 0x259 与普通 fd
 */
#define RT_FD_BASE	0x5A0UL
#define RT_FD_LAST	(RT_FD_BASE + 0xFFUL)

static unsigned long g_target;    /* 被改写函数的入口地址 */
static unsigned long g_orig;      /* 原始 sys_ioctl 地址（跳转回退用） */
static u8 g_saved[16];            /* 入口前 16 字节备份 */
static bool g_on;

/* 前向声明：hookch 提供的分发与判定 */
extern long QM_dispatch_ioctl(unsigned int op, unsigned long arg);

/* ---- 绝对跳转：和 RT 的 branch_absolute 等价 ---- */
static const u32 rt_stub[4] __attribute__((aligned(8))) = {
	0x58000050,	/* ldr x16, #8   */
	0xd61f0200,	/* br  x16       */
	0x00000000,	/* .quad 低 32 位 */
	0x00000000,	/* .quad 高 32 位 */
};

/* 运行时分发入口：x0 = pt_regs*，与 RT 的 sys_ioctl hook 同构 */
long rthook_ioctl_entry(const struct pt_regs *regs)
{
	unsigned long fd = regs->regs[0];
	void __user *uptr = (void __user *)regs->regs[1];
	unsigned int op;

	if (fd >= RT_FD_BASE && fd <= RT_FD_LAST) {
		op = (unsigned int)QM_OP_BASE | (unsigned int)(fd - RT_FD_BASE);
		if (op == QM_HOOK_PROBE_OP)
			return (long)QM_CHAN_PROBE_OK;
		return QM_dispatch_ioctl(op, (unsigned long)uptr);
	}
	return ((long (*)(const struct pt_regs *))g_orig)(regs);
}

/*
 * 生成跳转补丁：把 target 入口换成跳到 rthook_ioctl_entry
 * 与 RT 一样使用 16 字节绝对跳转（超出 ±128MB 也能用）
 */
static int rt_patch_entry(unsigned long target, unsigned long dest)
{
	u8 buf[16];
	u32 lo = (u32)(dest & 0xffffffffu);
	u32 hi = (u32)(dest >> 32);

	memcpy(buf, rt_stub, 8);
	memcpy(buf + 8, &lo, 4);
	memcpy(buf + 12, &hi, 4);

	return QM_patch_kernel_text(target, buf, sizeof(buf));
}

static unsigned long resolve_sys_ioctl(void)
{
	static const char *const syms[] = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		/* 6.x 用 KCFI，没有 .cfi_jt 跳板 */
		"__arm64_sys_ioctl", "sys_ioctl",
#else
		/* 5.x 优先挂 .cfi_jt 跳板 */
		"__arm64_sys_ioctl.cfi_jt", "__arm64_sys_ioctl", "sys_ioctl",
#endif
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		unsigned long a = QM_kallsyms_lookup_name(syms[i]);
		if (a)
			return a;
	}
	return 0;
}

int rthook_install_ioctl(void)
{
	unsigned long target;
	int r;

	/*
	 * 这个引擎的“透传”是坏的：
	 *   g_orig = target 就是已打过 16 字节绝对跳转补丁的入口本身，
	 *   非通道 fd 会跳回自己 → 无限递归 → 内核栈溢出；
	 *   改成 target+16 又会跳过前 4 条指令（prologue 丢失），
	 *   普通 ioctl 全部行为错乱。
	 * 要恢复它必须补 trampoline（先重放被覆盖的 4 条指令再跳 target+16，
	 * 与 inlinehook.c 同一套做法）。在补齐之前默认不启用。
	 */
	if (!READ_ONCE(rt_hook_enable))
		return -ENOENT;

	target = resolve_sys_ioctl();

	if (!target)
		return -ENOENT;
	if (READ_ONCE(g_on))
		return 0;

	/* 备份原始入口前 16 字节，移除时原样写回 */
	memcpy(g_saved, (const void *)target, sizeof(g_saved));
	g_target = target;
	g_orig = target;

	r = rt_patch_entry(target, (unsigned long)rthook_ioctl_entry);
	if (r)
		return r;

	WRITE_ONCE(g_on, true);
	return 0;
}

void rthook_remove_ioctl(void)
{
	if (!READ_ONCE(g_on) || !g_target)
		return;

	WRITE_ONCE(g_on, false);
	QM_patch_kernel_text(g_target, g_saved, sizeof(g_saved));
	g_target = 0;
}

int rthook_state(void) { return READ_ONCE(g_on) ? 1 : 0; }

const char *rthook_engine_name(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
	return "rt-kcfi";
#else
	return "rt-cfi-jt";
#endif
}
