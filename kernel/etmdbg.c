#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/mm.h>
#include <linux/version.h>
#include <asm/ptrace.h>

#include "etmdbg.h"
#include "ext/arm64_reg.h"
#include "ext/arm64_etmdbg.h"

/*
 * 单 CPU 追踪（TRBE）。参考实现按 CPU 各持一份 state，
 * 这里同样按 possible CPU 建数组，实际启用时只允许一个 CPU 在跑，
 * 避免多核同时写 trace buffer 造成互相覆盖。
 */

/*
 * kvcalloc/kvfree 在 5.8 之前不一定有；老内核退回 vmalloc + memset，
 * 状态数组很小（几 KB），两种分配方式都可以。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define ETM_ALLOC_STATES(n)  kvcalloc((n), sizeof(struct arm64_etmdbg_cpu_state), GFP_KERNEL)
#define ETM_FREE_STATES(p)   kvfree(p)
#else
#define ETM_ALLOC_STATES(n)  kzalloc((n) * sizeof(struct arm64_etmdbg_cpu_state), GFP_KERNEL)
#define ETM_FREE_STATES(p)   kfree(p)
#endif

static struct arm64_etmdbg_cpu_state *g_states;
static int g_cpu = -1;
static int g_active;
static DEFINE_MUTEX(g_etm_lock);

static void etm_setup_cpu(void *info)
{
	int cpu = smp_processor_id();
	struct arm64_etmdbg_cpu_state *st = &g_states[cpu];
	u64 *range = info;

	if (arm64_etmdbg_start(st, range[0], range[1], true, false) < 0)
		pr_info("QM-etm: cpu%d 启动失败\n", cpu);
}

static void etm_stop_cpu(void *info)
{
	int cpu = smp_processor_id();

	arm64_etmdbg_stop(&g_states[cpu], NULL);
}

int QM_etm_start(int cpu, u64 start, u64 stop)
{
	u64 range[2] = { start, stop };
	int r = 0;

	if (!g_states)
		return -ENODEV;
	if (cpu < 0 || cpu >= nr_cpu_ids || !cpu_online(cpu))
		return -EINVAL;

	mutex_lock(&g_etm_lock);
	if (g_active) {
		mutex_unlock(&g_etm_lock);
		return -EBUSY;
	}

	smp_call_function_single(cpu, etm_setup_cpu, range, 1);
	if (!g_states[cpu].trace_enabled) {
		r = -EOPNOTSUPP;	/* 该 SoC 无 TRBE 或滤器不支持 */
	} else {
		g_cpu = cpu;
		g_active = 1;
		pr_info("QM-etm: cpu%d 追踪 [0x%llx,0x%llx)\n", cpu, start, stop);
	}
	mutex_unlock(&g_etm_lock);
	return r;
}

int QM_etm_stop(void)
{
	int cpu;

	mutex_lock(&g_etm_lock);
	if (!g_active) {
		mutex_unlock(&g_etm_lock);
		return -ENOENT;
	}
	cpu = g_cpu;
	g_active = 0;
	mutex_unlock(&g_etm_lock);

	smp_call_function_single(cpu, etm_stop_cpu, NULL, 1);
	return 0;
}

int QM_etm_read(void *dst, size_t cap, size_t *out_len)
{
	size_t n;

	if (!g_states || g_cpu < 0)
		return -ENODEV;
	if (!dst || !out_len)
		return -EINVAL;

	n = arm64_etmdbg_copy_trace(&g_states[g_cpu], dst, cap);
	*out_len = n;
	return n ? 0 : -ENODATA;
}

void QM_etm_stat(struct QM_etm_stat *out)
{
	struct arm64_etmdbg_cpu_state *st;

	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!g_states || g_cpu < 0)
		return;

	st = &g_states[g_cpu];
	out->active = g_active;
	out->cpu = g_cpu;
	out->trace_size = arm64_etmdbg_trace_size(st);
	out->last_write = st->last_write;
	out->last_pc = st->last_exception_pc;
	out->status = (int)st->last_status;
}

int QM_etm_init(void)
{
	int n = num_possible_cpus();

	g_states = ETM_ALLOC_STATES(n);
	if (!g_states)
		return -ENOMEM;
	pr_info("QM-etm: 就绪（%d 个 CPU 槽位，按需启用）\n", n);
	return 0;
}

void QM_etm_exit(void)
{
	if (g_active)
		QM_etm_stop();
	ETM_FREE_STATES(g_states);
	g_states = NULL;
	g_cpu = -1;
}
