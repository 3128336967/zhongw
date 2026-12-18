#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/version.h>

#include "ghost.h"
#include "memory.h"
#include "resolve.h"
#include "sym.h"
#include "ext/arm64_ghost/arm64_ghost_region.h"

int (*qm_p4d_alloc)(struct mm_struct *, pgd_t *, unsigned long);
int (*qm_pud_alloc)(struct mm_struct *, p4d_t *, unsigned long);
int (*qm_pmd_alloc)(struct mm_struct *, pud_t *, unsigned long);
int (*qm_pte_alloc)(struct mm_struct *, pmd_t *);

static void QM_ghost_resolve_alloc(void)
{
	if (!qm_p4d_alloc)
		qm_p4d_alloc = (int (*)(struct mm_struct *, pgd_t *,
				       unsigned long))
			QM_resolve_sym("__p4d_alloc");
	if (!qm_pud_alloc)
		qm_pud_alloc = (int (*)(struct mm_struct *, p4d_t *,
				       unsigned long))
			QM_resolve_sym("__pud_alloc");
	if (!qm_pmd_alloc)
		qm_pmd_alloc = (int (*)(struct mm_struct *, pud_t *,
				       unsigned long))
			QM_resolve_sym("__pmd_alloc");
	if (!qm_pte_alloc)
		qm_pte_alloc = (int (*)(struct mm_struct *, pmd_t *))
			QM_resolve_sym("__pte_alloc");
}

/*
 * GHOST —— 无 VMA 的用户执行区（复用参考实现 arm64_ghost_region）
 *
 * 与旧版的区别：不再用 vm_mmap 建 VMA，而是：
 *   1. 在目标进程现有 VMA 之间的空洞里找一段页表项也为空的地址；
 *   2. 直接补齐页表并安装只读/可执行的末级 PTE，不创建 vm_area_struct；
 *   3. 物理页由本模块分配并直接 page_address 写入；
 *   4. 销毁时只清仍指向本模块物理页的 PTE，再刷新 TLB、释放页、mmput。
 *
 * 因此该区域不会出现在 /proc/<pid>/maps、/proc/<pid>/smaps、numa_maps，
 * find_vma()/mincore() 也找不到；但页表项本身仍存在，/proc/<pid>/pagemap
 * 或直接检查页表仍可能看到，这与参考实现一致。
 */

struct QM_ghost_ent {
	int used;
	int tgid;
	u64 size;
	u64 written;
	struct arm64_ghost_region region;
};

#define QM_GHOST_MAX 4
static struct QM_ghost_ent g_ghost[QM_GHOST_MAX];
static DEFINE_MUTEX(g_ghost_lock);

static struct QM_ghost_ent *ghost_find(pid_t tgid)
{
	int i;

	for (i = 0; i < QM_GHOST_MAX; i++) {
		if (g_ghost[i].used && g_ghost[i].tgid == tgid)
			return &g_ghost[i];
	}
	return NULL;
}

int QM_ghost_reserve(pid_t tgid, u64 size, u64 near, u64 *base_out)
{
	struct QM_ghost_ent *e = NULL;
	struct arm64_ghost_region region;
	int i, r;

	if (!size || size > QM_GHOST_MAX_SIZE)
		return -EINVAL;

	mutex_lock(&g_ghost_lock);
	if (ghost_find(tgid)) {
		mutex_unlock(&g_ghost_lock);
		return -EBUSY;
	}
	for (i = 0; i < QM_GHOST_MAX; i++) {
		if (!g_ghost[i].used) {
			e = &g_ghost[i];
			break;
		}
	}
	if (!e) {
		mutex_unlock(&g_ghost_lock);
		return -ENOSPC;
	}

	memset(&region, 0, sizeof(region));
	QM_ghost_resolve_alloc();
	r = arm64_ghost_region_reserve(tgid, (size_t)size, near, &region);
	if (r) {
		mutex_unlock(&g_ghost_lock);
		return r;
	}

	e->tgid = tgid;
	e->size = size;
	e->written = 0;
	e->region = region;
	e->used = 1;
	mutex_unlock(&g_ghost_lock);

	if (base_out)
		*base_out = region.user_va;
	pr_info("QM-ghost: tgid=%d 预留 %llu 字节 @0x%llx (无 VMA, %u 页)\n",
		tgid, size, region.user_va, region.page_count);
	return 0;
}

int QM_ghost_write(u64 base, const void *data, size_t size)
{
	int i;

	if (!data || !size)
		return -EINVAL;

	mutex_lock(&g_ghost_lock);
	for (i = 0; i < QM_GHOST_MAX; i++) {
		struct QM_ghost_ent *e = &g_ghost[i];
		const u8 *src = data;
		size_t left = size;
		u64 off;

		if (!e->used)
			continue;
		if (base < e->region.user_va ||
		    base + size > e->region.user_va + e->region.mapped_size)
			continue;
		off = base - e->region.user_va;
		while (left) {
			unsigned int idx = (unsigned int)(off >> PAGE_SHIFT);
			size_t page_off = off & (PAGE_SIZE - 1);
			size_t chunk = min_t(size_t, left, PAGE_SIZE - page_off);
			void *mapping;

			if (idx >= e->region.page_count)
				break;
			mapping = page_address(e->region.pages[idx]);
			if (!mapping) {
				mutex_unlock(&g_ghost_lock);
				return -EFAULT;
			}
			memcpy((u8 *)mapping + page_off, src, chunk);
			QM_flush_kernel_code(mapping, PAGE_SIZE);
			src += chunk;
			off += chunk;
			left -= chunk;
		}
		if (left) {
			mutex_unlock(&g_ghost_lock);
			return -EFAULT;
		}
		e->written += size;
		mutex_unlock(&g_ghost_lock);
		return 0;
	}
	mutex_unlock(&g_ghost_lock);
	return -ENOENT;
}

int QM_ghost_info(pid_t tgid, struct QM_ghost_info *out)
{
	struct QM_ghost_ent *e;
	int r = -ENOENT;

	if (!out)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	mutex_lock(&g_ghost_lock);
	e = ghost_find(tgid);
	if (e) {
		out->active = 1;
		out->tgid = e->tgid;
		out->base = e->region.user_va;
		out->size = e->size;
		out->written = e->written;
		out->status = 0;
		r = 0;
	}
	mutex_unlock(&g_ghost_lock);
	return r;
}

int QM_ghost_destroy(pid_t tgid)
{
	struct QM_ghost_ent *e;
	int r = -ENOENT;

	mutex_lock(&g_ghost_lock);
	e = ghost_find(tgid);
	if (e) {
		arm64_ghost_region_destroy(&e->region);
		memset(e, 0, sizeof(*e));
		r = 0;
	}
	mutex_unlock(&g_ghost_lock);
	return r;
}

/*
 * 卸载/目标退出时清掉全部 ghost 区。
 * 无 VMA 后目标进程的 exit_mmap 不会负责清理这些 PTE，因此必须在模块
 * 卸载或目标清理路径里主动清 PTE、刷新 TLB、释放物理页并归还 mm。
 */
int QM_ghost_exit_all(void)
{
	int i, n = 0;

	for (i = 0; i < QM_GHOST_MAX; i++) {
		if (g_ghost[i].used) {
			if (QM_ghost_destroy((pid_t)g_ghost[i].tgid) == 0)
				n++;
		}
	}
	return n;
}

bool QM_ghost_filter_pagemap(struct mm_struct *mm, void __user *buf,
			     loff_t pos, size_t len)
{
	int i;
	bool hit = false;
	u64 zero = 0;

	if (!mm || !buf || !len || pos < 0)
		return false;
	if (!mutex_trylock(&g_ghost_lock))
		return false;
	for (i = 0; i < QM_GHOST_MAX; i++) {
		struct QM_ghost_ent *e = &g_ghost[i];
		unsigned int j;

		if (!e->used || e->region.mm != mm)
			continue;
		for (j = 0; j < e->region.page_count; j++) {
			u64 va = e->region.user_va + (u64)j * PAGE_SIZE;
			u64 off = (va >> PAGE_SHIFT) * 8;

			if (off < (u64)pos ||
			    off + 8 > (u64)pos + (u64)len)
				continue;
			if (QM_copy_to_user_nofault(
				    (char __user *)buf + (off - (u64)pos),
				    &zero, 8) == 0)
				hit = true;
		}
	}
	mutex_unlock(&g_ghost_lock);
	return hit;
}
