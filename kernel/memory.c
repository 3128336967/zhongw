#include "memory.h"
#include "compat.h"
#include "sym.h"
#include <linux/kconfig.h>
#include <linux/tty.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/gfp.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/pid.h>
#include <generated/uapi/linux/version.h>
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/highmem.h>
#include <linux/mm_types.h>
#include <linux/pagemap.h>
#include <linux/mman.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/jiffies.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/workqueue.h>
#include <asm/cpu.h>
#include <asm/io.h>
#include <asm/page.h>
#include <asm/pgtable.h>
#include <asm/memory.h>
#include <asm/cacheflush.h>
#include <asm/sysreg.h>
#define QM_SELF_MAX (1u * 1024 * 1024)
#define QM_SELF_CHUNK (256u * 1024u)
static struct QM_phys_map QM_map_phys(phys_addr_t pa, size_t size)
{
	struct QM_phys_map m = { .area = NULL, .addr = NULL };
	pa &= PAGE_MASK;
	size = PAGE_ALIGN(size);
	if (!size)
		return m;
	if (!QM_pa_is_ram(pa))
		return m;
	/*
	 * RAM 页已经在 TTBR1 线性映射中。直接 __va() 访问，不再为每个目标
	 * 用户物理页建立 VM_IOREMAP/vmalloc 映射：PUBG 内核辅助分析中已明确
	 * 点出，反作弊可以在内核侧监控 ioremap 指向用户物理页的行为；同时
	 * 这也省掉每页 get_vm_area + ioremap_page_range + vunmap 的开销。
	 * 设备/非 RAM 物理页在本函数开头已由 QM_pa_is_ram() 拒绝。
	 */
	m.addr = __va(pa);
	return m;
}
/*
 * 仅内核 text patching 使用独立可写映射：text 的直接映射在部分内核上
 * 被 mark_rodata_ro() 设为只读，不能直接 __va 写入。此路径映射的是内核
 * text 物理页，不是目标用户页，不用于 PUBGM 目标内存读写。
 */
static struct QM_phys_map QM_map_phys_ioremap(phys_addr_t pa, size_t size)
{
	struct QM_phys_map m = { .area = NULL, .addr = NULL };
	unsigned long addr, end;
	int ret;

	pa &= PAGE_MASK;
	size = PAGE_ALIGN(size);
	if (!size || !QM_pa_is_ram(pa))
		return m;
	m.area = QM_get_vm_area_caller(size, VM_IOREMAP, VMALLOC_START, VMALLOC_END,
					__builtin_return_address(0));
	if (!m.area)
		return m;
	m.addr = m.area->addr;
	addr = (unsigned long)m.addr;
	end = addr + size;
	ret = QM_ioremap_page_range(addr, end, pa, PAGE_KERNEL);
	if (ret) {
		QM_vunmap(m.addr, m.area);
		m.area = NULL;
		m.addr = NULL;
	}
	return m;
}
static void QM_unmap_phys(struct QM_phys_map *m)
{
	if (!m || !m->area)
		return;
	QM_vunmap(m->addr, m->area);
	m->area = NULL;
	m->addr = NULL;
}
#if defined(CONFIG_PGTABLE_LEVELS) && (CONFIG_PGTABLE_LEVELS > 0)
#define QM_PGTABLE_LEVELS CONFIG_PGTABLE_LEVELS
#else
#define QM_PGTABLE_LEVELS 4
#endif
#define QM_PT_BITS	(PAGE_SHIFT - 3)
#define QM_PT_IDXMASK	((1UL << QM_PT_BITS) - 1)
#define QM_PTE_AF	((pteval_t)1 << 10)
static inline unsigned long QM_lidx(unsigned long va, int lv)
{
	return (va >> (PAGE_SHIFT + (unsigned int)lv * QM_PT_BITS)) & QM_PT_IDXMASK;
}
static int QM_pgtable_levels_cached;
static int QM_ttbr1_vabits(void)
{
	u64 tcr = read_sysreg(tcr_el1);
	u32 t1sz = (u32)((tcr >> 16) & 0x3fUL);
	int vabits = 64 - (int)t1sz;
	if (vabits < 32 || vabits > 52)
		return 0;
	return vabits;
}
static int mm_pgd_off = -1;
module_param(mm_pgd_off, int, 0644);
MODULE_PARM_DESC(mm_pgd_off, "-1=编译期 offsetof(struct mm_struct,pgd); 否则按此字节偏移取");
static int mm_task_size_off = -1;
module_param(mm_task_size_off, int, 0644);
MODULE_PARM_DESC(mm_task_size_off, "-1=编译期 offsetof(mm_struct,task_size); 否则按此字节偏移取");
static atomic_t g_pgd_bad = ATOMIC_INIT(0);
static inline bool QM_kaddr_ok(const void *p)
{
	return ((unsigned long)p >> 48) == 0xffffUL;
}
static inline pgd_t *QM_mm_pgd(struct mm_struct *mm)
{
	pgd_t *pgd;
	if (!mm)
		return NULL;
	if (mm_pgd_off >= 0 && mm_pgd_off <= 4096)
		pgd = *(pgd_t **)((char *)mm + mm_pgd_off);
	else
		pgd = mm->pgd;
	if (!QM_kaddr_ok(pgd)) {
		if (atomic_inc_return(&g_pgd_bad) <= 3)
			pr_err("QM: mm->pgd 取到非内核地址 %px (mm=%px, off=%d) —— "
			       "struct mm_struct 布局不符, 用 mm_pgd_off= 指定真实偏移\n",
			       pgd, mm, mm_pgd_off);
		return NULL;
	}
	return pgd;
}
static inline unsigned long QM_mm_task_size(struct mm_struct *mm)
{
	if (!mm)
		return 0;
	if (mm_task_size_off >= 0 && mm_task_size_off <= 4096)
		return *(unsigned long *)((char *)mm + mm_task_size_off);
	return mm->task_size;
}
bool QM_is_user_va(struct mm_struct *mm, unsigned long va)
{
	unsigned long ts = QM_mm_task_size(mm);

	if (!ts || ts > (1UL << 52))
		ts = 1UL << 48;
	if (va < (1UL << 12))
		return false;
	return va < ts;
}
bool QM_pa_is_ram(phys_addr_t pa)
{
	unsigned long pfn = __phys_to_pfn(pa & PAGE_MASK);

	if (!pfn_valid(pfn))
		return false;
	return pfn_to_page(pfn) != NULL;
}
bool QM_pa_is_user_data(phys_addr_t pa)
{
	unsigned long pfn = __phys_to_pfn(pa & PAGE_MASK);
	struct page *page;

	if (!QM_pa_is_ram(pa))
		return false;
	page = pfn_to_page(pfn);
	if (PageReserved(page) || PageTable(page))
		return false;
	if (!page_count(page))
		return false;
	return true;
}
bool QM_pa_may_write(phys_addr_t pa)
{
	unsigned long pfn = __phys_to_pfn(pa & PAGE_MASK);
	struct page *page;

	if (!QM_pa_is_user_data(pa))
		return false;
	page = pfn_to_page(pfn);
	return atomic_read(&page->_mapcount) >= 0;
}
static atomic_t g_x_last_kind;
static atomic_t g_x_last_err;
static atomic_t g_x_last_len;
static atomic64_t g_x_last_va;
static atomic64_t g_x_last_pa;
static void QM_xfer_note(int kind, uintptr_t va, phys_addr_t pa, size_t len, int err)
{
	atomic_set(&g_x_last_kind, kind);
	atomic_set(&g_x_last_err, err);
	atomic_set(&g_x_last_len, (int)len);
	atomic64_set(&g_x_last_va, (s64)va);
	atomic64_set(&g_x_last_pa, (s64)pa);
}
int QM_xfer_last(char *buf, size_t len)
{
	int n;

	if (!buf || len < 32)
		return 0;
	if (!atomic_read(&g_x_last_kind))
		return snprintf(buf, len, "xfer-last: none\n");
	n = snprintf(buf, len, "xfer-last: %s va=%#llx pa=%#llx len=%d err=%d\n",
		     atomic_read(&g_x_last_kind) == 2 ? "write" : "read",
		     (unsigned long long)atomic64_read(&g_x_last_va),
		     (unsigned long long)atomic64_read(&g_x_last_pa),
		     atomic_read(&g_x_last_len), atomic_read(&g_x_last_err));
	return n < (int)len ? n : (int)len - 1;
}
static int trace_read;
module_param(trace_read, int, 0644);
MODULE_PARM_DESC(trace_read, ">0 时前 N 次读打印 va/pa/结果, 定位读路径 panic 用");
static atomic_t g_trace_seq = ATOMIC_INIT(0);
static inline bool QM_tracing(void)
{
	return trace_read > 0 && atomic_read(&g_trace_seq) <= trace_read;
}
static int QM_pgtable_levels(void)
{
	int lv = READ_ONCE(QM_pgtable_levels_cached);
	int vabits, n;
	if (lv)
		return lv;
	vabits = QM_ttbr1_vabits();
	if (!vabits && current && current->mm) {
		unsigned long ts = QM_mm_task_size(current->mm);
		if (ts >= (1UL << 32))
			vabits = 63 - __builtin_clzll((unsigned long long)ts);
	}
	if (vabits < 25)
		vabits = 39;
	n = (vabits - PAGE_SHIFT + QM_PT_BITS - 1) / QM_PT_BITS;
	if (n < 3 || n > 5)
		n = 3;
	WRITE_ONCE(QM_pgtable_levels_cached, n);
	pr_info("QM: vabits=%d pgtables=%d level(s)\n", vabits, n);
	return n;
}
#define QM_TR_SLOTS 4096
struct QM_tr_slot {
	unsigned long va_page;
	phys_addr_t pa_page;
	unsigned long stamp;
};
static struct QM_tr_slot g_tr_slots[QM_TR_SLOTS];
static DEFINE_SPINLOCK(g_tr_lock);
static atomic64_t g_stat_tr_hits = ATOMIC64_INIT(0);
static atomic64_t g_stat_tr_misses = ATOMIC64_INIT(0);
static int tr_cache = 0;
module_param(tr_cache, int, 0644);
MODULE_PARM_DESC(tr_cache, "1=缓存 VA->PA 翻译(快, 但 2s 内目标可能已经 remap/释放, 读到旧页) 0=每次重新遍历页表(默认, 安全)");
static int tr_ttl_ms = 2000;
module_param(tr_ttl_ms, int, 0644);
MODULE_PARM_DESC(tr_ttl_ms, "翻译缓存存活毫秒数, 默认 2000");
void QM_tr_cache_purge(void)
{
	unsigned long flags;
	spin_lock_irqsave(&g_tr_lock, flags);
	memset(g_tr_slots, 0, sizeof(g_tr_slots));
	spin_unlock_irqrestore(&g_tr_lock, flags);
}
static bool QM_tr_lookup(unsigned long va_page, phys_addr_t *pa_page)
{
	struct QM_tr_slot *s;
	bool hit = false;
	if (!tr_cache)
		return false;
	s = &g_tr_slots[(va_page >> PAGE_SHIFT) & (QM_TR_SLOTS - 1)];
	spin_lock(&g_tr_lock);
	if (s->va_page == va_page && s->pa_page &&
	    time_before(jiffies, s->stamp + msecs_to_jiffies(tr_ttl_ms))) {
		*pa_page = s->pa_page;
		hit = true;
	}
	spin_unlock(&g_tr_lock);
	if (hit)
		atomic64_inc(&g_stat_tr_hits);
	else
		atomic64_inc(&g_stat_tr_misses);
	return hit;
}
static void QM_tr_store(unsigned long va_page, phys_addr_t pa_page)
{
	struct QM_tr_slot *s;
	if (!tr_cache || !pa_page)
		return;
	s = &g_tr_slots[(va_page >> PAGE_SHIFT) & (QM_TR_SLOTS - 1)];
	spin_lock(&g_tr_lock);
	s->va_page = va_page;
	s->pa_page = pa_page & PAGE_MASK;
	s->stamp = jiffies;
	spin_unlock(&g_tr_lock);
}
static pte_t *QM_mm_pte_locate_at(struct mm_struct *mm, unsigned long va,
				    int levels, struct QM_phys_map *out_m)
{
	pgd_t *pgd;
	phys_addr_t pa;
	struct QM_phys_map m;
	pteval_t val, type;
	int lv;
	if (!mm || levels < 3 || levels > 5)
		return NULL;
	va &= PAGE_MASK;
	pgd = QM_mm_pgd(mm);
	if (!pgd)
		return NULL;
	pgd += QM_lidx(va, levels - 1);
	if (QM_tracing())
		pr_info("QM: pgd=%px va=%lx levels=%d\n", pgd, va, levels);
	val = pgd_val(*pgd);
	if (!val || (val & 0x3) != 0x3)
		return NULL;
	pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
	if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
		return NULL;
	for (lv = levels - 2; lv >= 0; lv--) {
		pteval_t *entry;
		m = QM_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return NULL;
		entry = (pteval_t *)m.addr + QM_lidx(va, lv);
		val = READ_ONCE(*entry);
		if (!val) {
			QM_unmap_phys(&m);
			return NULL;
		}
		type = val & 0x3;
		if (lv == 0) {
			if (type != 0x3) {
				QM_unmap_phys(&m);
				return NULL;
			}
			if (out_m)
				*out_m = m;
			else
				QM_unmap_phys(&m);
			return (pte_t *)entry;
		}
		if (type != 0x3) {
			QM_unmap_phys(&m);
			return NULL;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		QM_unmap_phys(&m);
		if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
			return NULL;
	}
	return NULL;
}
static pte_t *QM_mm_pte_locate(struct mm_struct *mm, unsigned long va,
				 struct QM_phys_map *out_m)
{
	return QM_mm_pte_locate_at(mm, va, QM_pgtable_levels(), out_m);
}
phys_addr_t translate_linear_address(struct mm_struct *mm, uintptr_t va)
{
	struct QM_phys_map m = { .area = NULL, .addr = NULL };
	unsigned long va_page = va & PAGE_MASK;
	pte_t *pte;
	phys_addr_t pa;
	if (!mm)
		return 0;
	if (QM_tr_lookup(va_page, &pa))
		return pa + (va & (PAGE_SIZE - 1));
	{
		int cerr = -EINVAL;
		u64 v = QM_pte_read_cached(mm, (unsigned long)va, &cerr);

		if (!cerr) {
			pte_t tv;

			if (!(v & 1))
				return 0;
			tv = __pte(v);
			pa = (phys_addr_t)(pte_pfn(tv) << PAGE_SHIFT) +
			     (va & (PAGE_SIZE - 1));
			if (!QM_pa_is_user_data(pa & PAGE_MASK))
				return 0;
			QM_tr_store(va_page, pa & PAGE_MASK);
			return pa;
		}
	}
	pte = QM_mm_pte_locate(mm, va, &m);
	if (!pte)
		return 0;
	if (pte_none(QM_ptep_get(pte)) || !pte_present(QM_ptep_get(pte))) {
		QM_unmap_phys(&m);
		return 0;
	}
	pa = (phys_addr_t)(pte_pfn(QM_ptep_get(pte)) << PAGE_SHIFT) +
	     (va & (PAGE_SIZE - 1));
	QM_unmap_phys(&m);
	if (!QM_pa_is_user_data(pa & PAGE_MASK))
		return 0;
	QM_tr_store(va_page, pa & PAGE_MASK);
	return pa;
}
static inline void QM_flush_tlb_va(unsigned long va)
{
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" (va >> PAGE_SHIFT) : "memory");
}
int QM_kernel_page_ro_state(unsigned long va, bool *is_ro);
static bool allow_block_patch;
module_param(allow_block_patch, bool, 0644);
MODULE_PARM_DESC(allow_block_patch, "force allow AP[2] patch on executable block leaf");
static int QM_kpage_validate(unsigned long va, int levels, bool *leaf_block,
			       pteval_t *leaf_val)
{
	struct QM_phys_map m;
	phys_addr_t pa;
	pteval_t val, type;
	int lv;
	if (levels < 3 || levels > 5)
		return -EINVAL;
	if (!(va >> 63)) {
		pr_err("QM: force_rw va=%lx 不在内核高半区\n", va);
		return -EINVAL;
	}
	pa = (phys_addr_t)(read_sysreg(ttbr1_el1) & PHYS_MASK & (s32)PAGE_MASK);
	if (!pa) {
		pr_err("QM: ttbr1 root pa = 0\n");
		return -EINVAL;
	}
	for (lv = levels - 1; lv >= 0; lv--) {
		pteval_t *entry;
		m = QM_map_phys(pa, PAGE_SIZE);
		if (!m.addr) {
			pr_err("QM: force_rw lv%d map %pa failed\n", lv, &pa);
			return -EINVAL;
		}
		entry = (pteval_t *)m.addr + QM_lidx(va, lv);
		val = READ_ONCE(*entry);
		QM_unmap_phys(&m);
		type = val & 0x3;
		if (!val) {
			pr_err("QM: force_rw lv%d none va=%lx idx=%lu (levels=%d)\n",
			       lv, va, QM_lidx(va, lv), levels);
			return -EINVAL;
		}
		if (lv == 0) {
			if (type != 0x3) {
				pr_err("QM: force_rw pte bad va=%lx val=%llx\n",
				       va, (unsigned long long)val);
				return -EINVAL;
			}
			if (!(val & QM_PTE_AF)) {
				pr_err("QM: force_rw pte AF=0 va=%lx val=%llx\n",
				       va, (unsigned long long)val);
				return -EINVAL;
			}
			*leaf_block = false;
			*leaf_val = val;
			return 0;
		}
		if (type == 0x1) {
			if (!(val & QM_PTE_AF)) {
				pr_err("QM: force_rw lv%d block AF=0 va=%lx val=%llx\n",
				       lv, va, (unsigned long long)val);
				return -EINVAL;
			}
			*leaf_block = true;
			*leaf_val = val;
			return 0;
		}
		if (type != 0x3) {
			pr_err("QM: force_rw lv%d bad va=%lx val=%llx\n",
			       lv, va, (unsigned long long)val);
			return -EINVAL;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		if (!IS_ALIGNED(pa, PAGE_SIZE) || !pa) {
			pr_err("QM: force_rw lv%d table pa bad %llx\n",
			       lv, (unsigned long long)pa);
			return -EINVAL;
		}
	}
	return -EINVAL;
}
static int QM_kpage_patch(unsigned long va, bool writable, int levels)
{
	const pteval_t AP_RO = (pteval_t)1 << 7;
	struct QM_phys_map m;
	phys_addr_t pa;
	pteval_t val;
	int lv;
	pa = (phys_addr_t)(read_sysreg(ttbr1_el1) & PHYS_MASK & (s32)PAGE_MASK);
	for (lv = levels - 1; lv >= 0; lv--) {
		pteval_t *entry;
		pteval_t type;
		m = QM_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return -EINVAL;
		entry = (pteval_t *)m.addr + QM_lidx(va, lv);
		val = READ_ONCE(*entry);
		type = val & 0x3;
		if (lv == 0 || type == 0x1) {
			pteval_t new = writable ? (val & ~AP_RO) : (val | AP_RO);
			WRITE_ONCE(*entry, new);
			QM_unmap_phys(&m);
			QM_flush_tlb_va(va);
			return 0;
		}
		if (type != 0x3) {
			QM_unmap_phys(&m);
			return -EINVAL;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		QM_unmap_phys(&m);
	}
	return -EINVAL;
}
int QM_force_kernel_page_rw(unsigned long va, bool writable)
{
	const pteval_t PXN = (pteval_t)1 << 53;
	const pteval_t UXN = (pteval_t)1 << 54;
	bool leaf_block = false;
	pteval_t leaf_val = 0;
	int ret, levels;
	va &= PAGE_MASK;
	levels = QM_pgtable_levels();
	ret = QM_kpage_validate(va, levels, &leaf_block, &leaf_val);
	if (ret)
		return ret;
	if (leaf_block) {
		bool nx = (leaf_val & PXN) && (leaf_val & UXN);
		if (!nx && !allow_block_patch) {
			pr_err("QM: block 叶子是可执行段, 拒绝改写 (val=%llx)\n",
			       (unsigned long long)leaf_val);
			return -EINVAL;
		}
		if (!allow_block_patch)
			pr_info("QM: block 叶子 NX 数据段, 整块 2MB 临时开放 (val=%llx)\n",
				(unsigned long long)leaf_val);
	}
	ret = QM_kpage_patch(va, writable, levels);
	if (ret == 0) {
		static bool QM_lv_ok;
		if (!QM_lv_ok) {
			QM_lv_ok = true;
			pr_info("QM: kernel pgtables = %d level(s), leaf %s\n",
				levels, leaf_block ? "block" : "page");
		}
		{
			bool is_ro = false;
			if (QM_kernel_page_ro_state(va, &is_ro) == 0 &&
			    is_ro == writable) {
				pr_err("QM: force_rw va=%lx 未生效 (writable=%d is_ro=%d)\n",
				       va, (int)writable, (int)is_ro);
				return -EPERM;
			}
		}
	}
	return ret;
}
int QM_kernel_page_ro_state(unsigned long va, bool *is_ro)
{
	const pteval_t AP_RO = (pteval_t)1 << 7;
	struct QM_phys_map m;
	phys_addr_t pa;
	pteval_t val, leaf_val = 0;
	bool leaf_block = false;
	int lv, levels, ret;
	if (!is_ro)
		return -EINVAL;
	va &= PAGE_MASK;
	levels = QM_pgtable_levels();
	ret = QM_kpage_validate(va, levels, &leaf_block, &leaf_val);
	if (ret)
		return ret;
	pa = (phys_addr_t)(read_sysreg(ttbr1_el1) & PHYS_MASK & (s32)PAGE_MASK);
	for (lv = levels - 1; lv >= 0; lv--) {
		pteval_t *entry;
		pteval_t type;
		m = QM_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return -EINVAL;
		entry = (pteval_t *)m.addr + QM_lidx(va, lv);
		val = READ_ONCE(*entry);
		QM_unmap_phys(&m);
		type = val & 0x3;
		if (lv == 0 || type == 0x1) {
			*is_ro = !!(val & AP_RO);
			return 0;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
	}
	return -EINVAL;
}
int QM_va_to_pa(unsigned long va, phys_addr_t *pa_out)
{
	phys_addr_t pa;
	pteval_t leaf_val = 0;
	bool leaf_block = false;
	int levels, ret;
	if (!pa_out)
		return -EINVAL;
	levels = QM_pgtable_levels();
	ret = QM_kpage_validate(va, levels, &leaf_block, &leaf_val);
	if (ret)
		return ret;
	if (leaf_block) {
		pr_err("QM: va_to_pa block leaf 不支持 va=%lx\n", va);
		return -ERANGE;
	}
	pa = (phys_addr_t)(leaf_val & PHYS_MASK & (s32)PAGE_MASK);
	pa += va & ~PAGE_MASK;
	*pa_out = pa;
	return 0;
}
int QM_patch_kernel_text(unsigned long va, const void *buf, size_t len)
{
	unsigned long off = va & ~PAGE_MASK;
	const u8 *src = (const u8 *)buf;
	if (!buf || !len)
		return -EINVAL;
	while (len) {
		struct QM_phys_map m;
		phys_addr_t pa;
		unsigned long page_va = va & PAGE_MASK;
		size_t chunk = min((size_t)len, (size_t)(PAGE_SIZE - off));
		if (QM_va_to_pa(page_va, &pa))
			return -EFAULT;
		m = QM_map_phys_ioremap(pa, PAGE_SIZE);
		if (!m.addr) {
			pr_err("QM: patch map pa=%pa failed va=%lx\n",
			       &pa, va);
			return -ENOMEM;
		}
		memcpy((u8 *)m.addr + off, src, chunk);
		QM_unmap_phys(&m);
		QM_flush_kernel_code((void *)page_va, PAGE_SIZE);
		off = 0;
		va += chunk;
		src += chunk;
		len -= chunk;
	}
	return 0;
}
pteval_t QM_shadow_pte_get(struct mm_struct *mm, unsigned long va, int *err)
{
	struct QM_phys_map m = { .area = NULL, .addr = NULL };
	pte_t *pte;
	pteval_t val = 0;
	if (err)
		*err = -EINVAL;
	if (!mm)
		return 0;
	pte = QM_mm_pte_locate(mm, va, &m);
	if (!pte)
		return 0;
	val = pte_val(QM_ptep_get(pte));
	QM_unmap_phys(&m);
	if (err)
		*err = 0;
	return val;
}
int QM_shadow_pte_set(struct mm_struct *mm, unsigned long va, pteval_t mask, pteval_t val)
{
	struct QM_phys_map m = { .area = NULL, .addr = NULL };
	pte_t *pte;
	pteval_t old, new;
	if (!mm)
		return -EINVAL;
	pte = QM_mm_pte_locate(mm, va, &m);
	if (!pte)
		return -EINVAL;
	old = pte_val(QM_ptep_get(pte));
	new = (old & ~mask) | (val & mask);
	WRITE_ONCE(*(pteval_t *)pte, new);
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\ttlbi vale1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" ((va & PAGE_MASK) >> PAGE_SHIFT) : "memory");
	QM_unmap_phys(&m);
	return 0;
}
static void QM_flush_code_range(void *kaddr, size_t len)
{
	unsigned long a = (unsigned long)kaddr & ~63UL;
	unsigned long end = ((unsigned long)kaddr + len + 63UL) & ~63UL;
	unsigned long p;
	for (p = a; p < end; p += 64)
		asm volatile("dc cvau, %0" : : "r"(p) : "memory");
	asm volatile("dsb ish" : : : "memory");
	for (p = a; p < end; p += 64)
		asm volatile("ic ivau, %0" : : "r"(p) : "memory");
	asm volatile("dsb ish\n\tisb" : : : "memory");
}
void QM_flush_kernel_code(void *kaddr, size_t len)
{
	unsigned long a = (unsigned long)kaddr & ~63UL;
	unsigned long end = ((unsigned long)kaddr + len + 63UL) & ~63UL;
	unsigned long p;
	for (p = a; p < end; p += 64)
		asm volatile("dc cvau, %0" : : "r"(p) : "memory");
	asm volatile("dsb ish" : : : "memory");
	asm volatile("ic ialluis" : : : "memory");
	asm volatile("dsb ish" : : : "memory");
	asm volatile("isb" : : : "memory");
}
struct QM_remote_map_req {
	struct work_struct work;
	struct completion done;
	struct mm_struct *mm;
	unsigned long hint;
	unsigned long len;
	unsigned long addr;
	int unmap;
	int ret;
};
static void QM_remote_map_work(struct work_struct *work)
{
	struct QM_remote_map_req *r = container_of(work, struct QM_remote_map_req, work);
	if (!r->mm) {
		r->ret = -EINVAL;
		complete(&r->done);
		return;
	}
	if (QM_kthread_use_mm(r->mm) != 0) {
		r->ret = -EOPNOTSUPP;
		complete(&r->done);
		return;
	}
	if (r->unmap) {
		r->ret = QM_vm_munmap(r->addr, r->len);
	} else {
		unsigned long a = QM_vm_mmap(NULL, r->hint, r->len,
					  PROT_READ | PROT_WRITE | PROT_EXEC,
					  MAP_PRIVATE | MAP_ANONYMOUS |
					  MAP_FIXED_NOREPLACE, 0);
		if (IS_ERR_VALUE(a)) {
			r->addr = 0;
			r->ret = (int)a;
		} else {
			r->addr = a;
			r->ret = 0;
		}
	}
	QM_kthread_unuse_mm(r->mm);
	complete(&r->done);
}
static int QM_remote_map(struct mm_struct *mm, unsigned long hint,
			   unsigned long len, int unmap, unsigned long *addr)
{
	struct QM_remote_map_req r;
	memset(&r, 0, sizeof(r));
	INIT_WORK(&r.work, QM_remote_map_work);
	init_completion(&r.done);
	r.mm = mm;
	r.hint = hint & PAGE_MASK;
	r.len = PAGE_ALIGN(len);
	r.unmap = unmap;
	r.addr = addr ? (*addr & PAGE_MASK) : 0;
	schedule_work(&r.work);
	wait_for_completion(&r.done);
	if (r.ret)
		return r.ret;
	if (addr && !unmap)
		*addr = r.addr;
	return 0;
}
unsigned long QM_map_exec_page_in(struct mm_struct *mm, unsigned long hint)
{
	unsigned long cand, got = 0;
	int i;
	if (!mm || !mmget_not_zero(mm))
		return 0;
	for (i = 0; i < 8; i++) {
		cand = (hint & ~((1UL << 21) - 1)) + ((unsigned long)(i + 1) << 21);
		if (QM_remote_map(mm, cand, PAGE_SIZE, 0, &got) == 0 && got)
			goto out;
	}
	if (QM_remote_map(mm, 0, PAGE_SIZE, 0, &got) != 0)
		got = 0;
	if (got) {
		unsigned long d = got > hint ? got - hint : hint - got;
		if (d >= (1UL << 27)) {
			unsigned long tmp = got;
			QM_remote_map(mm, tmp, PAGE_SIZE, 1, &tmp);
			got = 0;
		}
	}
out:
	QM_mmput(mm);
	return got;
}
int QM_unmap_in(struct mm_struct *mm, unsigned long addr, unsigned long len)
{
	int ret;
	if (!mm || !addr)
		return -EINVAL;
	if (!mmget_not_zero(mm))
		return -ESRCH;
	ret = QM_remote_map(mm, addr, len, 1, &addr);
	QM_mmput(mm);
	return ret;
}
int QM_pte_pin(struct mm_struct *mm, unsigned long va, struct QM_pte_pin *pin)
{
	pte_t *pte;
	if (!mm || !pin)
		return -EINVAL;
	memset(pin, 0, sizeof(*pin));
	pte = QM_mm_pte_locate(mm, va, &pin->map);
	if (!pte)
		return -EFAULT;
	pin->pte = (pteval_t *)pte;
	pin->valid = true;
	return 0;
}
void QM_pte_unpin(struct QM_pte_pin *pin)
{
	if (!pin || !pin->valid)
		return;
	QM_unmap_phys(&pin->map);
	pin->pte = NULL;
	pin->valid = false;
}
pteval_t QM_pte_pin_get(struct QM_pte_pin *pin)
{
	if (!pin || !pin->valid)
		return 0;
	return READ_ONCE(*pin->pte);
}
void QM_pte_pin_write(struct QM_pte_pin *pin, unsigned long va,
			pteval_t mask, pteval_t val)
{
	pteval_t old, new;
	if (!pin || !pin->valid)
		return;
	old = READ_ONCE(*pin->pte);
	new = (old & ~mask) | (val & mask);
	WRITE_ONCE(*pin->pte, new);
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\ttlbi vale1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" ((va & PAGE_MASK) >> PAGE_SHIFT) : "memory");
}
void QM_flush_code(void *kaddr, size_t len)
{
	QM_flush_code_range(kaddr, len);
}
int QM_shadow_attach(struct mm_struct *mm, unsigned long va, struct QM_shadow *sh)
{
	struct page *sp;
	struct page *op;
	pteval_t old, new;
	void *src;
	if (!mm || !sh)
		return -EINVAL;
	memset(sh, 0, sizeof(*sh));
	if (QM_pte_pin(mm, va, &sh->pin) != 0)
		return -EFAULT;
	old = QM_pte_pin_get(&sh->pin);
	if (old & PTE_CONT) {
		QM_pte_unpin(&sh->pin);
		return -EOPNOTSUPP;
	}
	if (!(old & 1)) {
		QM_pte_unpin(&sh->pin);
		return -EFAULT;
	}
	op = pfn_to_page(pte_pfn(__pte(old)));
	if (!op || PageCompound(op)) {
		QM_pte_unpin(&sh->pin);
		return -EOPNOTSUPP;
	}
	get_page(op);
	sh->orig = op;
	sp = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!sp) {
		kh_put_page(sh->orig);
		QM_pte_unpin(&sh->pin);
		return -ENOMEM;
	}
	src = kmap_local_page(sh->orig);
	memcpy(page_address(sp), src, PAGE_SIZE);
	kunmap_local(src);
	flush_dcache_page(sp);
	new = (old & ~KH_PTE_PA_MASK) | KH_PHYS_TO_PTE(page_to_phys(sp));
	new |= PTE_AF;
	QM_pte_pin_write(&sh->pin, va, ~(pteval_t)0, new);
	sh->page = sp;
	sh->saved = old;
	sh->kva = page_address(sp);
	sh->remapped = true;
	sh->exec_ok = !(old & PTE_UXN);
	return 0;
}
int QM_shadow_detach(struct mm_struct *mm, unsigned long va, struct QM_shadow *sh)
{
	if (!sh || !sh->remapped)
		return -EINVAL;
	QM_pte_pin_write(&sh->pin, va, ~(pteval_t)0, sh->saved);
	QM_pte_unpin(&sh->pin);
	if (sh->orig)
		kh_put_page(sh->orig);
	if (sh->page)
		__free_pages(sh->page, 0);
	memset(sh, 0, sizeof(*sh));
	return 0;
}
static bool QM_va_nofault_xfer(uintptr_t va, void *buf, size_t size, bool write)
{
	if (write)
		return QM_copy_to_user_nofault((void __user *)va, buf, size) == 0;
	return QM_copy_from_user_nofault(buf, (const void __user *)va, size) == 0;
}
static bool QM_process_va_xfer(struct mm_struct *mm, uintptr_t va,
				 void *buf, size_t size, bool write)
{
	uintptr_t cur = va;
	char *b = buf;
	size_t left = size;
	if (!mm || !buf)
		return false;
	if (in_atomic() || irqs_disabled()) {
		if (mm != current->mm)
			return false;
		return QM_va_nofault_xfer(cur, b, left, write);
	}
	while (left)
	{
		phys_addr_t pa;
		size_t off, chunk;
		struct QM_phys_map m;
		pa = translate_linear_address(mm, cur);
		if (!pa)
			return false;
		pa &= PAGE_MASK;
		off = cur & (PAGE_SIZE - 1);
		chunk = PAGE_SIZE - off;
		if (chunk > left)
			chunk = left;
		m = QM_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return false;
		if (write)
			memcpy((char *)m.addr + off, b, chunk);
		else
			memcpy(b, (char *)m.addr + off, chunk);
		QM_unmap_phys(&m);
		b += chunk;
		cur += chunk;
		left -= chunk;
	}
	return true;
}
bool QM_read_process_va(struct mm_struct *mm, uintptr_t va, void *buf, size_t size)
{
	if (!mm || !buf)
		return false;
	return QM_process_va_xfer(mm, va, buf, size, false);
}
bool QM_write_process_va(struct mm_struct *mm, uintptr_t va, const void *buf, size_t size)
{
	if (!mm || !buf)
		return false;
	return QM_process_va_xfer(mm, va, (void *)buf, size, true);
}
#define QM_MAP_SLOTS 1024
#define QM_MAP_TTL   (3 * HZ)
struct QM_map_slot {
	phys_addr_t pa;
	struct vm_struct *area;
	void *addr;
	unsigned long stamp;
};
static bool map_cache = true;
module_param(map_cache, bool, 0644);
MODULE_PARM_DESC(map_cache, "1=复用单页映射(默认, 快) 0=每次读重新映射(旧行为, 慢)");
static struct QM_map_slot g_map_slots[QM_MAP_SLOTS];
static DEFINE_MUTEX(g_map_mutex);
static atomic64_t g_stat_reads = ATOMIC64_INIT(0);
static atomic64_t g_stat_hits = ATOMIC64_INIT(0);
static atomic64_t g_stat_misses = ATOMIC64_INIT(0);
static atomic64_t g_stat_evicts = ATOMIC64_INIT(0);
static void QM_slot_free(struct QM_map_slot *s)
{
	if (s->area)
		QM_vunmap(s->addr, s->area);
	memset(s, 0, sizeof(*s));
}
void QM_map_cache_purge(void)
{
	int i;
	QM_tr_cache_purge();
	mutex_lock(&g_map_mutex);
	for (i = 0; i < QM_MAP_SLOTS; i++)
		QM_slot_free(&g_map_slots[i]);
	mutex_unlock(&g_map_mutex);
}
void QM_map_cache_get_stats(struct QM_map_stats *out)
{
	int i, used = 0;
	if (!out)
		return;
	mutex_lock(&g_map_mutex);
	for (i = 0; i < QM_MAP_SLOTS; i++)
		if (g_map_slots[i].addr)
			used++;
	mutex_unlock(&g_map_mutex);
	out->reads = (uint64_t)atomic64_read(&g_stat_reads);
	out->hits = (uint64_t)atomic64_read(&g_stat_hits);
	out->misses = (uint64_t)atomic64_read(&g_stat_misses);
	out->evicts = (uint64_t)atomic64_read(&g_stat_evicts);
	out->cached = (uint64_t)used;
#ifdef QM_HAVE_TR_STATS
	out->tr_hits = (uint64_t)atomic64_read(&g_stat_tr_hits);
	out->tr_misses = (uint64_t)atomic64_read(&g_stat_tr_misses);
#endif
}
static struct QM_map_slot *QM_slot_of(phys_addr_t pa_page)
{
	return &g_map_slots[(pa_page >> PAGE_SHIFT) & (QM_MAP_SLOTS - 1)];
}
static void *QM_slot_lookup_locked(phys_addr_t pa_page)
{
	unsigned long now = jiffies;
	struct QM_map_slot *s = QM_slot_of(pa_page);
	struct QM_phys_map m;
	if (s->addr) {
		if (s->pa == pa_page && !time_after(now, s->stamp + QM_MAP_TTL)) {
			s->stamp = now;
			atomic64_inc(&g_stat_hits);
			return s->addr;
		}
		QM_slot_free(s);
		atomic64_inc(&g_stat_evicts);
	}
	m = QM_map_phys(pa_page, PAGE_SIZE);
	atomic64_inc(&g_stat_misses);
	if (!m.addr)
		return NULL;
	s->pa = pa_page;
	s->area = m.area;
	s->addr = m.addr;
	s->stamp = now;
	return s->addr;
}
static void *QM_slot_peek_locked(phys_addr_t pa_page)
{
	unsigned long now = jiffies;
	struct QM_map_slot *s = QM_slot_of(pa_page);

	if (s->addr && s->pa == pa_page && !time_after(now, s->stamp + QM_MAP_TTL)) {
		s->stamp = now;
		atomic64_inc(&g_stat_hits);
		return s->addr;
	}
	return NULL;
}
static pteval_t *QM_walk_pte_ptr_locked(struct mm_struct *mm, unsigned long va,
					  bool atomic, int *err)
{
	pgd_t *pgd;
	phys_addr_t pa;
	pteval_t val, *entry;
	void *kva;
	int levels, lv;

	if (err)
		*err = -EINVAL;
	if (!mm)
		return NULL;
	levels = QM_pgtable_levels();
	pgd = QM_mm_pgd(mm);
	if (!pgd)
		return NULL;
	va &= PAGE_MASK;
	val = pgd_val(pgd[QM_lidx(va, levels - 1)]);
	if (!val || (val & 0x3) != 0x3)
		return NULL;
	pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
	if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
		return NULL;
	for (lv = levels - 2; lv >= 0; lv--) {
		if (!QM_pa_is_ram(pa))
			return NULL;
		kva = atomic ? QM_slot_peek_locked(pa) : QM_slot_lookup_locked(pa);
		if (!kva)
			return NULL;
		entry = (pteval_t *)kva + QM_lidx(va, lv);
		val = READ_ONCE(*entry);
		if (lv == 0) {
			if (err)
				*err = 0;
			return entry;
		}
		if (!val || (val & 0x3) != 0x3)
			return NULL;
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
			return NULL;
	}
	return NULL;
}
u64 QM_pte_read_cached(struct mm_struct *mm, unsigned long va, int *err)
{
	pteval_t *p;
	u64 v = 0;

	if (err)
		*err = -EINVAL;
	if (!mm)
		return 0;
	if (!mutex_trylock(&g_map_mutex))
		return 0;
	p = QM_walk_pte_ptr_locked(mm, va, in_atomic() || irqs_disabled(), err);
	if (p)
		v = READ_ONCE(*p);
	mutex_unlock(&g_map_mutex);
	return v;
}
int QM_pte_write_cached(struct mm_struct *mm, unsigned long va, pteval_t mask,
			  pteval_t val)
{
	pteval_t *p, old;
	int err = -EINVAL;

	if (!mm)
		return -EINVAL;
	if (!mutex_trylock(&g_map_mutex))
		return -EAGAIN;
	p = QM_walk_pte_ptr_locked(mm, va, in_atomic() || irqs_disabled(), &err);
	if (!p) {
		mutex_unlock(&g_map_mutex);
		return -ENOENT;
	}
	old = READ_ONCE(*p);
	WRITE_ONCE(*p, (old & ~mask) | (val & mask));
	mutex_unlock(&g_map_mutex);
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\ttlbi vale1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" ((va & PAGE_MASK) >> PAGE_SHIFT) : "memory");
	return 0;
}
static bool QM_read_cached_page(phys_addr_t pa_page, size_t off,
				  void __user *buffer, size_t size, bool safe)
{
	void *kva;
	bool ok = false;
	if (!map_cache || in_atomic() || irqs_disabled())
		return false;
	if (off + size > PAGE_SIZE)
		return false;
	if (!mutex_trylock(&g_map_mutex))
		return false;
	kva = QM_slot_lookup_locked(pa_page);
	if (kva) {
		if (safe)
			kh_dcache_clean_inval_poc((char *)kva + off, size);
		ok = copy_to_user(buffer, (char *)kva + off, size) == 0;
	}
	mutex_unlock(&g_map_mutex);
	return ok;
}
static bool QM_write_cached_page(phys_addr_t pa_page, size_t off,
				   const void __user *buffer, size_t size)
{
	void *kva;
	bool ok = false;
	if (!map_cache || in_atomic() || irqs_disabled())
		return false;
	if (off + size > PAGE_SIZE)
		return false;
	if (!mutex_trylock(&g_map_mutex))
		return false;
	kva = QM_slot_lookup_locked(pa_page);
	if (kva) {
		ok = copy_from_user((char *)kva + off, buffer, size) == 0;
		if (ok)
			kh_flush_dcache((char *)kva + off, size);
	}
	mutex_unlock(&g_map_mutex);
	return ok;
}
static bool read_physical_direct(phys_addr_t pa, void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct QM_phys_map m;
	atomic64_inc(&g_stat_reads);
	if (off + size <= PAGE_SIZE && QM_read_cached_page(base, off, buffer, size, false))
		return true;
	m = QM_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	if (copy_to_user(buffer, (char *)m.addr + off, size)) {
		QM_unmap_phys(&m);
		return false;
	}
	QM_unmap_phys(&m);
	return true;
}
static bool write_physical_direct(phys_addr_t pa, const void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct QM_phys_map m;
	if (off + size <= PAGE_SIZE && QM_write_cached_page(base, off, buffer, size))
		return true;
	m = QM_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	if (copy_from_user((char *)m.addr + off, buffer, size)) {
		QM_unmap_phys(&m);
		return false;
	}
	kh_flush_dcache((char *)m.addr + off, size);
	QM_unmap_phys(&m);
	return true;
}
static bool read_physical_nocache(phys_addr_t pa, void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct QM_phys_map m;
	atomic64_inc(&g_stat_reads);
	if (off + size <= PAGE_SIZE && QM_read_cached_page(base, off, buffer, size, true))
		return true;
	m = QM_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	kh_dcache_clean_inval_poc((char *)m.addr + off, size);
	if (copy_to_user(buffer, (char *)m.addr + off, size)) {
		QM_unmap_phys(&m);
		return false;
	}
	QM_unmap_phys(&m);
	return true;
}
static bool write_physical_nocache(phys_addr_t pa, const void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct QM_phys_map m;
	if (off + size <= PAGE_SIZE && QM_write_cached_page(base, off, buffer, size))
		return true;
	m = QM_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	if (copy_from_user((char *)m.addr + off, buffer, size)) {
		QM_unmap_phys(&m);
		return false;
	}
	kh_flush_dcache((char *)m.addr + off, size);
	QM_unmap_phys(&m);
	return true;
}
bool read_physical_address(phys_addr_t pa, void __user *buffer, size_t size, int mode)
{
	if (mode == MODE_SAFE)
		return read_physical_nocache(pa, buffer, size);
	return read_physical_direct(pa, buffer, size);
}
bool write_physical_address(phys_addr_t pa, const void __user *buffer, size_t size, int mode)
{
	if (mode == MODE_SAFE)
		return write_physical_nocache(pa, buffer, size);
	return write_physical_direct(pa, buffer, size);
}
struct mm_struct *session_get_mm(struct driver_session *sess)
{
	struct mm_struct *mm;

	if (!sess)
		return NULL;
	if (!sess->task)
		return NULL;
	mm = kh_get_task_mm(sess->task);
	if (!mm)
		return NULL;
	if (!mmget_not_zero(mm)) {
		QM_mmput(mm);
		return NULL;
	}
	/* 返回 mmget_not_zero() 那一份引用；调用方负责 QM_mmput() */
	QM_mmput(mm);
	return mm;
}
static bool QM_tr_range_cached(uintptr_t addr, size_t size)
{
	while (size) {
		phys_addr_t pa;
		size_t chunk = min(size, (size_t)(PAGE_SIZE - (addr & (PAGE_SIZE - 1))));

		if (!QM_tr_lookup(addr & PAGE_MASK, &pa))
			return false;
		addr += chunk;
		size -= chunk;
	}
	return true;
}

static bool __read_mm(struct mm_struct *mm, uintptr_t addr, void __user *buffer, size_t size, int mode)
{
	bool skip_lock;

	if (!mm || !buffer || !size)
		return false;
	if (addr + size < addr)
		return false;
	skip_lock = (mode == MODE_FAST) && QM_tr_range_cached(addr, size);
	if (!skip_lock)
		kh_mmap_read_lock(mm);
	while (size > 0)
	{
		phys_addr_t pa;
		size_t chunk;
		pa = translate_linear_address(mm, addr);
		if (!pa)
		{
			QM_xfer_note(1, addr, 0, size, -ENOENT);
			if (QM_tracing())
				pr_info("QM: rd va=%lx 翻译失败\n", (unsigned long)addr);
			break;
		}
		chunk = min(size, (size_t)(PAGE_SIZE - (addr & (PAGE_SIZE - 1))));
		if (QM_tracing())
			pr_info("QM: rd va=%lx -> pa=%llx chunk=%zu\n",
				(unsigned long)addr, (unsigned long long)pa, chunk);
		QM_xfer_note(1, addr, pa, chunk, 0);
		if (!read_physical_address(pa, buffer, chunk, mode)) {
			QM_xfer_note(1, addr, pa, chunk, -EIO);
			break;
		}
		addr += chunk;
		buffer += chunk;
		size -= chunk;
	}
	if (!skip_lock)
		kh_mmap_read_unlock(mm);
	return size == 0;
}
/*
 * 对私有映射的只读 PTE 走内核自己的 handle_mm_fault() 完成写时复制。
 * handle_mm_fault() 本身不做 do_user_addr_fault() 的 VM_WRITE 权限检查，
 * 和 GUP 的 FOLL_FORCE 路径一样可以在只读私有 VMA 上 COW；新页是否可写
 * 仍由 maybe_mkwrite(vma) 按 VMA 权限决定，只读代码页的 PTE 仍保持只读。
 * 这样 file-backed 代码/rodata 页不会被直接改 page cache；随后按新 PTE
 * 物理直写。共享映射和只读匿名映射（本来就是私有页）不走这里。
 *
 * 返回值：1 已 COW；0 不需要/无法判断 COW；-1 必须 COW 但失败，调用方
 * 不能退回直接物理写，否则仍会改共享页。
 */
static int QM_cow_break(struct mm_struct *mm, uintptr_t addr)
{
	struct vm_area_struct *vma;
	u64 pte;
	unsigned int ret;
	int err;

	if (in_atomic() || irqs_disabled())
		return 0;
	vma = QM_find_vma(mm, addr);
	if (!vma)
		return 0;
	if (vma->vm_flags & VM_SHARED)
		return 0;
	if (!(vma->vm_flags & VM_WRITE) && !vma->vm_file)
		return 0;
	pte = QM_pte_read_cached(mm, addr, &err);
	if (err || !pte || !(pte & 1))
		return 0;
	if (pte_write(__pte(pte)))
		return 0;
	ret = QM_handle_mm_fault(vma, addr,
				 FAULT_FLAG_WRITE | FAULT_FLAG_REMOTE, NULL);
	if (ret & VM_FAULT_ERROR)
		return -1;
	QM_tr_cache_purge();
	return 1;
}
static bool __write_mm(struct mm_struct *mm, uintptr_t addr, const void __user *buffer, size_t size, int mode)
{
	bool skip_lock = false;

	if (!mm || !buffer || !size)
		return false;
	if (addr + size < addr)
		return false;
	if (!skip_lock)
		kh_mmap_read_lock(mm);
	while (size > 0)
	{
		phys_addr_t pa;
		size_t chunk;
		struct vm_area_struct *vma;
		bool exec_page;
		if (QM_cow_break(mm, addr) < 0) {
			QM_xfer_note(2, addr, 0, size, -EFAULT);
			break;
		}
		pa = translate_linear_address(mm, addr);
		if (!pa) {
			QM_xfer_note(2, addr, 0, size, -ENOENT);
			break;
		}
		chunk = min(size, (size_t)(PAGE_SIZE - (addr & (PAGE_SIZE - 1))));
		QM_xfer_note(2, addr, pa, chunk, 0);
		vma = QM_find_vma(mm, addr);
		exec_page = vma && (vma->vm_flags & VM_EXEC);
		if (!QM_pa_may_write(pa & PAGE_MASK)) {
			QM_xfer_note(2, addr, pa, chunk, -EPERM);
			break;
		}
		if (!write_physical_address(pa, buffer, chunk, mode)) {
			QM_xfer_note(2, addr, pa, chunk, -EIO);
			break;
		}
		if (exec_page)
			QM_flush_kernel_code((void *)__va(pa & PAGE_MASK), chunk);
		addr += chunk;
		buffer += chunk;
		size -= chunk;
	}
	if (!skip_lock)
		kh_mmap_read_unlock(mm);
	return size == 0;
}
static bool QM_self_read(uintptr_t src, void __user *dst, size_t size)
{
	void *tmp;
	size_t left = size, chunk;

	if (!size || src + size < src)
		return false;
	atomic64_inc(&g_stat_reads);
	tmp = kvmalloc(min_t(size_t, size, (size_t)QM_SELF_CHUNK), GFP_KERNEL);
	if (!tmp)
		return false;
	while (left) {
		chunk = min_t(size_t, left, (size_t)QM_SELF_CHUNK);
		if (copy_from_user(tmp, (void __user *)src, chunk))
			goto fail;
		if (copy_to_user(dst, tmp, chunk))
			goto fail;
		src += chunk;
		dst += chunk;
		left -= chunk;
	}
	kvfree(tmp);
	return true;
fail:
	kvfree(tmp);
	return false;
}
static bool QM_self_write(uintptr_t dst, const void __user *src, size_t size)
{
	void *tmp;
	size_t left = size, chunk;

	if (!size || dst + size < dst)
		return false;
	tmp = kvmalloc(min_t(size_t, size, (size_t)QM_SELF_CHUNK), GFP_KERNEL);
	if (!tmp)
		return false;
	while (left) {
		chunk = min_t(size_t, left, (size_t)QM_SELF_CHUNK);
		if (copy_from_user(tmp, src, chunk))
			goto fail;
		if (copy_to_user((void __user *)dst, tmp, chunk))
			goto fail;
		src += chunk;
		dst += chunk;
		left -= chunk;
	}
	kvfree(tmp);
	return true;
fail:
	kvfree(tmp);
	return false;
}
static void QM_flush_user_exec(struct mm_struct *mm, uintptr_t addr, size_t size)
{
	while (size > 0) {
		struct vm_area_struct *vma = QM_find_vma(mm, addr);
		size_t chunk = min(size, (size_t)(PAGE_SIZE -
						  (addr & (PAGE_SIZE - 1))));

		if (vma && (vma->vm_flags & VM_EXEC)) {
			phys_addr_t pa = translate_linear_address(mm, addr);

			if (pa)
				QM_flush_kernel_code((void *)__va(pa & PAGE_MASK),
						     chunk);
		}
		addr += chunk;
		size -= chunk;
	}
}
bool read_process_memory(struct driver_session *sess, uintptr_t addr, void __user *buffer, size_t size)
{
	struct mm_struct *mm;
	bool result;
	if (!size)
		return false;
	if (trace_read > 0) {
		int n = atomic_inc_return(&g_trace_seq);
		if (n <= trace_read)
			pr_info("QM: rd#%d va=%lx size=%zu mode=%d\n",
				n, (unsigned long)addr, size, sess ? sess->read_mode : -1);
	}
	if (sess && sess->task && sess->task->mm == current->mm)
		return QM_self_read(addr, buffer, size);
	mm = session_get_mm(sess);
	if (!mm) {
		if (QM_tracing())
			pr_info("QM: rd 取 mm 失败\n");
		return false;
	}
	if (QM_tracing())
		pr_info("QM: rd mm=%px pgd=%px\n", mm, QM_mm_pgd(mm));
	result = __read_mm(mm, addr, buffer, size, sess->read_mode);
	if (!result && sess->read_mode == MODE_FAST) {
		QM_tr_cache_purge();
		result = __read_mm(mm, addr, buffer, size, sess->read_mode);
	}
	if (QM_tracing())
		pr_info("QM: rd 完成 result=%d\n", (int)result);
	QM_mmput(mm);
	return result;
}
bool write_process_memory(struct driver_session *sess, uintptr_t addr, const void __user *buffer, size_t size)
{
	struct mm_struct *mm;
	bool result;
	if (!size)
		return false;
	if (sess && sess->task && sess->task->mm == current->mm) {
		bool ok = QM_self_write(addr, buffer, size);

		if (ok)
			QM_flush_user_exec(current->mm, addr, size);
		return ok;
	}
	mm = session_get_mm(sess);
	if (!mm)
		return false;
	result = __write_mm(mm, addr, buffer, size, sess->read_mode);
	if (!result && sess->read_mode == MODE_FAST) {
		QM_tr_cache_purge();
		result = __write_mm(mm, addr, buffer, size, sess->read_mode);
	}
	QM_mmput(mm);
	return result;
}
long read_process_memory_batch(struct driver_session *sess, PBATCH_REQUEST req)
{
	struct mm_struct *mm;
	uint32_t i;
	long done = 0;
	mm = session_get_mm(sess);
	if (!mm)
		return -ESRCH;
	for (i = 0; i < req->count; i++) {
		PBATCH_ITEM it = &req->items[i];
		if (it->size == 0 || it->buffer == NULL)
			continue;
		if (__read_mm(mm, it->addr, (void __user *)it->buffer, it->size, sess->read_mode))
			done++;
	}
	QM_mmput(mm);
	return done;
}
long write_process_memory_batch(struct driver_session *sess, PBATCH_REQUEST req)
{
	struct mm_struct *mm;
	uint32_t i;
	long done = 0;
	mm = session_get_mm(sess);
	if (!mm)
		return -ESRCH;
	for (i = 0; i < req->count; i++) {
		PBATCH_ITEM it = &req->items[i];
		if (it->size == 0 || it->buffer == NULL)
			continue;
		if (__write_mm(mm, it->addr, (const void __user *)it->buffer, it->size, sess->read_mode))
			done++;
	}
	QM_mmput(mm);
	return done;
}
int mmap_process_memory(struct driver_session *sess, struct vm_area_struct *vma,
                        uintptr_t target_va, size_t length)
{
	struct mm_struct *mm;
	phys_addr_t pa;
	unsigned long off;
	uintptr_t va;
	int ret = 0;
	mm = session_get_mm(sess);
	if (!mm)
		return -ESRCH;
	if (sess->read_mode == MODE_SAFE) {
		QM_mmput(mm);
		return -EOPNOTSUPP;
	}
	va = target_va & PAGE_MASK;
	off = vma->vm_start;
	while (va < target_va + length) {
		pa = translate_linear_address(mm, va);
		if (!pa)
			break;
		pa &= PAGE_MASK;
		if (QM_remap_pfn_range(vma, off, __phys_to_pfn(pa), PAGE_SIZE, vma->vm_page_prot)) {
			ret = -EAGAIN;
			break;
		}
		va += PAGE_SIZE;
		off += PAGE_SIZE;
	}
	QM_mmput(mm);
	return (off > vma->vm_start) ? 0 : ret;
}
struct driver_session *session_create(void)
{
	struct driver_session *sess;
	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return NULL;
	sess->read_mode = MODE_FAST;
	return sess;
}
void session_bind(struct driver_session *sess, pid_t pid)
{
	struct pid *pid_struct;
	struct task_struct *task;
	struct mm_struct *mm;

	if (!sess)
		return;
	QM_map_cache_purge();
	if (sess->task) {
		put_task_struct(sess->task);
		sess->task = NULL;
	}
	sess->bound = false;
	sess->tgid = 0;
	pid_struct = QM_find_get_pid(pid);
	if (!pid_struct)
		return;
	task = get_pid_task(pid_struct, PIDTYPE_PID);
	put_pid(pid_struct);
	if (!task)
		return;
	/*
	 * 三重存活判据：只看 task->mm 会把“正在退出”的目标也判成可用
	 * （PF_EXITING 已置但 exit_mm 还没跑），绑定后 1ms 就失效。
	 */
	if (!pid_alive(task) || (READ_ONCE(task->flags) & PF_EXITING)) {
		put_task_struct(task);
		return;
	}
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return;
	}
	if (!mmget_not_zero(mm)) {
		QM_mmput(mm);
		put_task_struct(task);
		return;
	}
	/* 两份引用都还回去：本模块不长期 pin mm，每次操作由 session_get_mm 现取 */
	QM_mmput(mm);
	QM_mmput(mm);
	sess->task = task;
	sess->tgid = pid;
	sess->bound = true;
	QM_tr_cache_purge();
}

/*
 * 惰性校验 + 自愈：目标死了就地拆会话，让后续 BIND 能干净重来。
 * 注意这里不长期持有 mm：长时间 pin 住一个已死进程的 mm 会把它的整个
 * 地址空间（页表 + 所有匿名页）永久留在内存里，反复 -9 直接 OOM。
 */
bool session_revalidate(struct driver_session *sess)
{
	struct task_struct *task;
	struct mm_struct *mm;

	if (!sess || !sess->bound)
		return false;
	if (!sess->task)
		goto dead;

	task = sess->task;
	if (!pid_alive(task) || (READ_ONCE(task->flags) & PF_EXITING))
		goto dead;

	mm = get_task_mm(task);
	if (!mm)
		goto dead;               /* exit_mm 已跑：地址空间没了 */
	if (!mmget_not_zero(mm)) {
		QM_mmput(mm);
		goto dead;
	}
	QM_mmput(mm);                  /* get_task_mm 的引用 */
	QM_mmput(mm);                  /* mmget_not_zero 的引用 */
	return true;

dead:
	/*
	 * 这里只判定、不拆会话：调用方（entry.c）需要先用旧的 sess->tgid
	 * 去清各个子系统里按 pid 记死的状态，然后再 session_reset()。
	 */
	return false;
}

/* 拆会话但保留结构体本身：避免与并发请求之间出现 kfree 造成的 UAF */
void session_reset(struct driver_session *sess)
{
	if (!sess)
		return;
	if (sess->task) {
		put_task_struct(sess->task);
		sess->task = NULL;
	}
	sess->bound = false;
	sess->tgid = 0;
	QM_tr_cache_purge();
}
void session_destroy(struct driver_session *sess)
{
	if (!sess)
		return;
	if (sess->task) {
		put_task_struct(sess->task);
		sess->task = NULL;
	}
	sess->bound = false;
	QM_map_cache_purge();
	kfree(sess);
}
