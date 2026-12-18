#include <linux/module.h>
#include <linux/moduleloader.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/insn.h>
#include <linux/version.h>

#include "inlinehook.h"
#include "memory.h"
#include "resolve.h"

/*
 * 可执行内存分配器跨版本差异：
 *   >= 6.10 : execmem_alloc / execmem_free
 *   >= 4.20 : module_alloc / module_memfree
 *   <  4.20 : module_alloc / vfree（4.19 配对释放就是 vfree）
 *
 * 这些函数在 Android GKI 上并不一定导出。直接调用会让 QM.ko 留下同名
 * 未解析符号，insmod 时整体失败；因此改成运行时解析，找不到时只影响
 * inline hook 安装，不拖垮驱动本体。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
#include <linux/execmem.h>
typedef void *(*qm_exec_alloc_fn_t)(enum execmem_type type, unsigned long size);
#else
typedef void *(*qm_exec_alloc_fn_t)(unsigned long size);
#endif

static qm_exec_alloc_fn_t g_qm_exec_alloc;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)
static void (*g_qm_exec_free)(void *addr);
#endif
typedef int (*qm_set_memory_x_fn_t)(unsigned long addr, int numpages);
static qm_set_memory_x_fn_t g_qm_set_memory_x;

static void qm_exec_free(void *addr);

static void *qm_exec_alloc(unsigned long size)
{
	qm_exec_alloc_fn_t fn = READ_ONCE(g_qm_exec_alloc);

	if (!fn) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
		fn = (qm_exec_alloc_fn_t)QM_resolve_sym("execmem_alloc");
#else
		fn = (qm_exec_alloc_fn_t)QM_resolve_sym("module_alloc");
#endif
		if (fn)
			WRITE_ONCE(g_qm_exec_alloc, fn);
	}
	if (!fn)
		return NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	return fn(EXECMEM_MODULE_TEXT, size);
#else
	{
		void *p = fn(size);

		if (!p)
			return NULL;
		if (!g_qm_set_memory_x)
			g_qm_set_memory_x = (qm_set_memory_x_fn_t)
				QM_resolve_sym("set_memory_x");
		if (!g_qm_set_memory_x) {
			qm_exec_free(p);
			return NULL;
		}
		if (g_qm_set_memory_x((unsigned long)p,
				      (int)(PAGE_ALIGN(size) / PAGE_SIZE))) {
			qm_exec_free(p);
			return NULL;
		}
		return p;
	}
#endif
}

static void qm_exec_free(void *addr)
{
	if (!addr)
		return;
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 20, 0)
	vfree(addr);
#else
	{
		void (*fn)(void *addr);

		fn = READ_ONCE(g_qm_exec_free);
		if (!fn) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
			fn = (void (*)(void *))QM_resolve_sym("execmem_free");
#else
			fn = (void (*)(void *))QM_resolve_sym("module_memfree");
#endif
			if (fn)
				WRITE_ONCE(g_qm_exec_free, fn);
		}
		if (fn)
			fn(addr);
	}
#endif
}

#define IH_STUB_LEN	16
#define IH_SAVE_INSNS	4

static struct QM_ih_hook *g_hooks;
static DEFINE_MUTEX(g_ih_lock);

/*
 * 不再用 stop_machine：5.10 前后它的参数个数不同（3 参数 / 2 参数），
 * 跨版本必然踩坑。改写走 QM_patch_kernel_text（内部做物理映射），
 * 之后 on_each_cpu 让各核刷一次 icache，效果等价且不依赖版本签名。
 */
static void ih_flush_cpu(void *info)
{
	unsigned long addr = (unsigned long)info;

	QM_flush_kernel_code((void *)addr, 16);
}

static int ih_patch(unsigned long addr, const void *buf, size_t len)
{
	int r = QM_patch_kernel_text(addr, buf, len);

	if (r)
		return r;
	on_each_cpu(ih_flush_cpu, (void *)addr, 1);
	return 0;
}

static void ih_build_stub(u8 *out, unsigned long dest)
{
	u32 lo = (u32)dest;
	u32 hi = (u32)(dest >> 32);
	u32 insn[2] = { 0x58000050u /* ldr x16, #8 */, 0xd61f0200u /* br x16 */ };

	memcpy(out, insn, 8);
	memcpy(out + 8, &lo, 4);
	memcpy(out + 12, &hi, 4);
}

struct QM_ih_hook *QM_ih_install(unsigned long target, unsigned long replace)
{
	struct QM_ih_hook *h;
	u8 stub[IH_STUB_LEN];
	int i, r;

	if (!target || !replace)
		return NULL;

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return NULL;

	h->target = target;
	h->replace = replace;

	/*
	 * trampoline：可执行内存，前 16 字节重放原指令，后面跳回。
	 * 用 module_alloc 而不是 __vmalloc：后者在 6.x 去掉了 prot 参数
	 * （3 参 → 2 参），跨版本签名不一致；module_alloc 各版本都可用，
	 * 且返回的就是可执行映射。
	 */
	h->tramp = (unsigned long)qm_exec_alloc(PAGE_SIZE);
	if (!h->tramp) {
		kfree(h);
		return NULL;
	}

	mutex_lock(&g_ih_lock);
	for (i = 0; i < IH_SAVE_INSNS; i++)
		h->saved[i] = ((const u32 *)target)[i];

	memcpy((void *)h->tramp, h->saved, IH_SAVE_INSNS * 4);
	ih_build_stub((u8 *)h->tramp + IH_SAVE_INSNS * 4,
		      target + IH_SAVE_INSNS * 4);
	QM_flush_kernel_code((void *)h->tramp, PAGE_SIZE);

	ih_build_stub(stub, replace);
	r = ih_patch(target, stub, IH_STUB_LEN);
	if (r) {
		mutex_unlock(&g_ih_lock);
		qm_exec_free((void *)h->tramp);
		kfree(h);
		return NULL;
	}

	h->next = g_hooks;
	g_hooks = h;
	mutex_unlock(&g_ih_lock);

	pr_info("QM-ih: hook %lx -> %lx tramp=%lx\n", target, replace, h->tramp);
	return h;
}

unsigned long QM_ih_tramp_of(struct QM_ih_hook *hook)
{
	return hook ? hook->tramp : 0;
}

unsigned long QM_ih_call_orig(struct QM_ih_hook *hook, struct pt_regs *regs)
{
	if (!hook)
		return 0;
	return ((unsigned long (*)(struct pt_regs *))hook->tramp)(regs);
}

void QM_ih_remove(struct QM_ih_hook *hook)
{
	struct QM_ih_hook **pp;

	if (!hook)
		return;

	mutex_lock(&g_ih_lock);
	for (pp = &g_hooks; *pp; pp = &(*pp)->next) {
		if (*pp == hook) {
			*pp = hook->next;
			break;
		}
	}
	ih_patch(hook->target, hook->saved, IH_SAVE_INSNS * 4);
	mutex_unlock(&g_ih_lock);

	if (hook->tramp)
		qm_exec_free((void *)hook->tramp);
	kfree(hook);
}

void QM_ih_remove_all(void)
{
	struct QM_ih_hook *h, *n;

	mutex_lock(&g_ih_lock);
	h = g_hooks;
	g_hooks = NULL;
	mutex_unlock(&g_ih_lock);

	while (h) {
		n = h->next;
		ih_patch(h->target, h->saved, IH_SAVE_INSNS * 4);
		if (h->tramp)
			qm_exec_free((void *)h->tramp);
		kfree(h);
		h = n;
	}
}

void *QM_exec_alloc(unsigned long size)
{
	if (!size)
		return NULL;
	return qm_exec_alloc(size);
}

void QM_exec_free(void *addr)
{
	qm_exec_free(addr);
}
