#ifndef _INLINEHOOK_H_
#define _INLINEHOOK_H_

/*
 * ARM64 inline hook 框架（移植自 lsnbm/Linux-android-arm64 的 inline_hook_frame）
 *
 * 与旧实现相比的区别：
 *   - 链表式 hook 链，支持同址多 hook 依次串联
 *   - 统一的 16 字节绝对跳转桩（ldr x16,#8 / br x16 / .quad target）
 *   - 原位保存被覆盖的 4 条指令，trampoline 里先重放再跳回
 *   - 打补丁走 stop_machine + 可写别名页 + icache 刷新
 */

#include <linux/types.h>
#include <asm/ptrace.h>

struct QM_ih_hook {
	unsigned long target;
	unsigned long replace;
	unsigned long tramp;
	u32 saved[4];
	struct QM_ih_hook *next;
};

void *QM_exec_alloc(unsigned long size);
void QM_exec_free(void *addr);

/* 安装：命中时调用 replace(regs)，未命中继续走原函数 */
struct QM_ih_hook *QM_ih_install(unsigned long target, unsigned long replace);
void QM_ih_remove(struct QM_ih_hook *hook);
void QM_ih_remove_all(void);
unsigned long QM_ih_tramp_of(struct QM_ih_hook *hook);

/* 由 replace 函数调用：走回原始函数 */
unsigned long QM_ih_call_orig(struct QM_ih_hook *hook, struct pt_regs *regs);

#endif
