/*
 * 低版本内核（< 5.15）没有 TRBE/TSB 相关定义，
 * ext/arm64_etmdbg.h 无法编译，这里给出同签名的空实现，
 * 保证 OP_ETM_* 调用返回 -EOPNOTSUPP 而不是链接失败。
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include "etmdbg.h"

int QM_etm_start(int cpu, u64 start, u64 stop)
{
	(void)cpu; (void)start; (void)stop;
	return -EOPNOTSUPP;
}

int QM_etm_stop(void) { return -EOPNOTSUPP; }

int QM_etm_read(void *dst, size_t cap, size_t *out_len)
{
	(void)dst; (void)cap;
	if (out_len)
		*out_len = 0;
	return -EOPNOTSUPP;
}

void QM_etm_stat(struct QM_etm_stat *out)
{
	if (out)
		memset(out, 0, sizeof(*out));
}

int QM_etm_init(void) { return 0; }
void QM_etm_exit(void) { }
