#ifndef _DEVADAPT_H_
#define _DEVADAPT_H_

/*
 * 设备/线程环境适配（移植自 lsnbm/Linux-android-arm64 的 arm64_env）
 *
 * 解决的是"同一份驱动在不同厂商内核上取不到线程上下文"的问题：
 *   - 按线程名取 TPIDR_EL0（TLS 基址）
 *   - 取 PACGA 密钥低/高 32 位（签名指针机型做指针还原用）
 *   - 每一步失败都返回独立的 status，不整体失败
 */

#include <linux/types.h>

#define QM_THREAD_NAME_LEN 16

struct QM_env {
	char thread_name[QM_THREAD_NAME_LEN];
	u64 tpidr_el0;
	u64 pacga_lo;
	u64 pacga_hi;
	int tls_status;
	int pacga_status;
};

/* 取指定进程里某个线程的环境参数 */
int QM_env_get(pid_t tgid, const char *thread_name, struct QM_env *out);

#endif
