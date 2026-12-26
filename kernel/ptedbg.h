#ifndef _PTEDBG_H_
#define _PTEDBG_H_

/*
 * PTE 执行断点（移植自 lsnbm/Linux-android-arm64 的 arm64_ptedbg）
 *
 * 把目标页的 UXN 置位，用 EL0 同步异常拦截取指，再由 arm64_decode +
 * arm64_emulate 成批重放指令，对目标进程透明。该机制需要完整模拟器
 * （QM_FULL_EMU=1）和 Q0-Q31 FP/SIMD 现场，非完整模式会直接返回
 * -EOPNOTSUPP，不再安装“命中一次就失效”的 PTE。
 *
 * 读/写断点无法用 PTE 安全表达：写保护会拦住 EL1 模拟器自己的 store，
 * 读保护必须清 PTE_USER 并改变 LDTR/STTR 语义。因此目前只支持
 * QM_PT_X，QM_PT_READ/QM_PT_WRITE 返回 -EOPNOTSUPP；数据断点请使用
 * IPIBP 硬件断点。保留枚举值是为了不破坏已有请求 ABI。
 */

#include <linux/types.h>
#include <linux/mm_types.h>

#define QM_PT_MAX	8

enum QM_pt_kind {
	QM_PT_READ  = 1,
	QM_PT_WRITE = 2,
	QM_PT_X     = 4,
};

struct QM_pt_stat {
	int   used;
	int   tgid;
	u64   va;
	u64   len;
	u32   kind;
	u64   hits;
	u64   last_pc;
	u64   last_x0;
	u64   target_hits;
	u64   target_errors;
	u64   lr_mismatches;
	u64   last_target_lr;
	u32   armed;
	u32   pad2;
};

int  QM_pt_add(pid_t tgid, u64 va, u64 len, u32 kind);
int  QM_pt_del(pid_t tgid, u64 va);
void QM_pt_clear(void);
int  QM_pt_release_tgid(pid_t tgid);   /* 目标退出后回收其全部槽位 */
int  QM_pt_query(struct QM_pt_stat *out, int max);
int  QM_pt_track_set(pid_t tgid, u64 va, u32 active, u32 freg_mask,
		     const u64 vals[3], u32 lr_delta, u32 post_insns);
int  QM_pt_init(void);
void QM_pt_exit(void);

#endif
