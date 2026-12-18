#ifndef _GHOST_H_
#define _GHOST_H_

/*
 * GHOST —— 影子页迁移（移植自 lsnbm/Linux-android-arm64 的 arm64_ghost）
 *
 * 用途：在目标进程里预留一段"影子"虚拟地址区，把代码/数据写进去并从原址跳转，
 *       原页保持原样（或留空壳），用于把热路径搬离被检测的地址范围。
 *
 * 与断点的区别：它不改断点、不改调试寄存器，只做地址迁移。
 */

#include <linux/types.h>

struct mm_struct;

#define QM_GHOST_MAX_SIZE (16UL << 20)

struct QM_ghost_info {
	int      active;
	int      tgid;
	u64      base;		/* 影子区起始 */
	u64      size;
	u64      written;	/* 已写入字节 */
	int      status;
};

/* 为进程预留影子区（near 为期望靠近的原地址，可为 0） */
int  QM_ghost_reserve(pid_t tgid, u64 size, u64 near, u64 *base_out);
/* 往影子区写代码/数据 */
int  QM_ghost_write(u64 base, const void *data, size_t size);
/* 把影子区里的代码入口记下来，供上层跳转用 */
int  QM_ghost_info(pid_t tgid, struct QM_ghost_info *out);
/* ACE maps/smaps 过滤用：无锁判断 [start,end) 是否落在某 tgid 的 ghost 区 */
bool QM_ghost_hides_range(pid_t tgid, unsigned long start, unsigned long end);
/* 任意进程读 /proc/<pid>/maps 时按 VMA 所属 mm 隐藏 ghost 区 */
bool QM_ghost_hides_vma(struct mm_struct *mm, unsigned long start,
			unsigned long end);
/* 释放 */
int  QM_ghost_destroy(pid_t tgid);
int  QM_ghost_exit_all(void);

#endif
