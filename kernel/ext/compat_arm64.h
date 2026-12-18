#ifndef _QM_COMPAT_ARM64_H_
#define _QM_COMPAT_ARM64_H_

/*
 * 移植来的 arm64_reg.h / arm64_emulate 依赖一些新内核才有的定义。
 * 版本阈值按实测确定：
 *   - arm_smccc_conduit / SMCCC_CONDUIT_* / ARM_SMCCC_OWNER_VENDOR_HYP
 *     在 5.4 的 arm-smccc.h 里已存在，4.19 没有 → 只在 < 5.0 补
 *   - uaccess_enable_privileged / uaccess_disable_privileged
 *     5.10 才有，4.19 与 5.4 都缺 → < 5.10 补
 *   - tsb_csync 在部分内核里是宏 → 用 #ifndef 宏守卫
 */

#include <linux/version.h>
#include <linux/types.h>

/*
 * 5.4 的 GKI ABI 不导出 kimage_vaddr，而 arm64 的 __pa()/virt_to_phys()
 * 内联会直接引用它。5.4 构建时把内联里的名字映射到模块自己的变量，
 * 由 /proc/kallsyms 引导后从内核 kimage_vaddr 取值；这样模块不再导入
 * kimage_vaddr，也不依赖 OEM 是否保留该非 KMI 导出。
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#define kimage_vaddr qm_kimage_vaddr
extern u64 qm_kimage_vaddr;
#endif

#include <linux/uaccess.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)

#ifndef ARM_SMCCC_OWNER_VENDOR_HYP
#define ARM_SMCCC_OWNER_VENDOR_HYP 6
#endif
#ifndef SMCCC_CONDUIT_NONE
#define SMCCC_CONDUIT_NONE 0x0
#endif
#ifndef SMCCC_CONDUIT_SMC
#define SMCCC_CONDUIT_SMC 0x1
#endif
#ifndef SMCCC_CONDUIT_HVC
#define SMCCC_CONDUIT_HVC 0x2
#endif

enum arm_smccc_conduit {
	QM_CONDUIT_NONE = SMCCC_CONDUIT_NONE,
	QM_CONDUIT_SMC = SMCCC_CONDUIT_SMC,
	QM_CONDUIT_HVC = SMCCC_CONDUIT_HVC,
};

#endif /* < 5.0 */

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)

#ifndef uaccess_enable_privileged
static inline void uaccess_enable_privileged(void)
{
	asm volatile("msr pan, #0" ::: "memory");
}
#endif
#ifndef uaccess_disable_privileged
static inline void uaccess_disable_privileged(void)
{
	asm volatile("msr pan, #1" ::: "memory");
}
#endif

#endif /* < 5.10 */

#ifndef tsb_csync
static inline void tsb_csync(void)
{
	asm volatile("dsb ish" ::: "memory");
}
#endif

#endif
