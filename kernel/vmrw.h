#ifndef _VMRW_H_
#define _VMRW_H_

/*
 * 跨页读写（移植自 lsnbm/Linux-android-arm64 的 virtual_memory_rw）
 *
 * 与旧实现相比的区别：
 *   - 以页为单位推进，单页失败不影响后续页，返回实际完成字节数
 *   - 每页先按目标 mm 的页表做物理页直读/直写（线性映射），失败回退
 *     QM_read_process_va/QM_write_process_va
 *   - 读写各自独立路径，写前做 PA 合法性检查，避免踩到不可写页
 */

#include <linux/types.h>
#include <linux/mm_types.h>

long QM_vmrw_read(struct mm_struct *mm, u64 va, void __user *ubuf, u64 size);
long QM_vmrw_write(struct mm_struct *mm, u64 va, const void __user *ubuf, u64 size);

#endif
