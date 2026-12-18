#ifndef _ETMDBG_H_
#define _ETMDBG_H_

/*
 * ETMDBG —— 第四种断点方案（移植自 lsnbm/Linux-android-arm64 的 arm64_etmdbg）
 *
 * 与前三种的本质区别：
 *   克隆页 / 双页表 改的是页表，IPI 改的是调试寄存器，
 *   ETM 走的是硬件追踪（TRBE：Trace Buffer Extension），
 *   目标进程的页表、调试寄存器、指令流全部不动 —— 最不可检测。
 *
 * 代价：需要 SoC 支持 TRBE（ARMv8.4+/v9 常见），且只能拿追踪快照，
 *       不能像断点那样暂停目标。
 */

#include <linux/types.h>

#define QM_ETM_IO_MAX (1024 * 1024)

struct QM_etm_stat {
	int   active;
	int   cpu;
	u64   start;
	u64   stop;
	u64   trace_size;
	u64   last_write;
	u64   last_pc;
	int   status;
};

/* 在指定 CPU 上开追踪：start/stop 是地址区间（如某模块 .text） */
int  QM_etm_start(int cpu, u64 start, u64 stop);
int  QM_etm_stop(void);
int  QM_etm_read(void *dst, size_t cap, size_t *out_len);
void QM_etm_stat(struct QM_etm_stat *out);
int  QM_etm_init(void);
void QM_etm_exit(void);

#endif
