#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/highmem.h>
#include <linux/version.h>
#include <asm/memory.h>

#include "vmrw.h"
#include "memory.h"

#define VMRW_CHUNK	256UL

/* 物理页直读：translate 成功且是 RAM 时走这条路，比 access_process_vm 快 */
static long vmrw_one_page_read(struct mm_struct *mm, u64 va, u8 *dst, size_t n)
{
	phys_addr_t pa;
	void *kva;

	pa = translate_linear_address(mm, (unsigned long)va);
	if (!pa || !QM_pa_is_ram(pa))
		return -EAGAIN;
	if (!QM_pa_is_user_data(pa))
		return -EFAULT;

	kva = __va(pa);
	if (!kva)
		return -EAGAIN;
	memcpy(dst, kva, n);
	return (long)n;
}

static long vmrw_one_page_write(struct mm_struct *mm, u64 va, const u8 *src, size_t n)
{
	phys_addr_t pa;
	void *kva;

	pa = translate_linear_address(mm, (unsigned long)va);
	if (!pa || !QM_pa_is_ram(pa))
		return -EAGAIN;
	if (!QM_pa_may_write(pa))
		return -EFAULT;

	kva = __va(pa);
	if (!kva)
		return -EAGAIN;
	memcpy(kva, src, n);
	return (long)n;
}

long QM_vmrw_read(struct mm_struct *mm, u64 va, void __user *ubuf, u64 size)
{
	u64 done = 0;

	if (!mm || !size)
		return -EINVAL;

	while (done < size) {
		u64 cur = va + done;
		u64 page_left = (cur | ~PAGE_MASK) + 1 - cur;
		size_t n = (size - done) < page_left ? (size - done) : page_left;
		u8 tmp[VMRW_CHUNK];
		size_t off = 0;
		long r;

		while (off < n) {
			size_t c = (n - off) > sizeof(tmp) ? sizeof(tmp) : (n - off);

			r = vmrw_one_page_read(mm, cur + off, tmp, c);
			if (r < 0) {
				if (!QM_read_process_va(mm, cur + off, tmp, c))
					break;
			}
			if (copy_to_user((u8 __user *)(uintptr_t)ubuf + done + off,
					 tmp, c))
				return done ? (long)done : -EFAULT;
			off += c;
		}
		done += off;
		if (off < n)
			break;	/* 这一页读不动就停，返回已读长度 */
	}
	return (long)done;
}

long QM_vmrw_write(struct mm_struct *mm, u64 va, const void __user *ubuf, u64 size)
{
	u64 done = 0;

	if (!mm || !size)
		return -EINVAL;

	while (done < size) {
		u64 cur = va + done;
		u64 page_left = (cur | ~PAGE_MASK) + 1 - cur;
		size_t n = (size - done) < page_left ? (size - done) : page_left;
		u8 tmp[VMRW_CHUNK];
		size_t off = 0;
		long r;

		while (off < n) {
			size_t c = (n - off) > sizeof(tmp) ? sizeof(tmp) : (n - off);

			if (copy_from_user(tmp,
					   (const u8 __user *)(uintptr_t)ubuf + done + off,
					   c))
				return done ? (long)done : -EFAULT;

			r = vmrw_one_page_write(mm, cur + off, tmp, c);
			if (r < 0 && !QM_write_process_va(mm, cur + off, tmp, c))
				break;
			off += c;
		}
		done += off;
		if (off < n)
			break;
	}
	return (long)done;
}
