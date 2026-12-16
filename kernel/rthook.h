#ifndef _QM_RTHOOK_H
#define _QM_RTHOOK_H

/*
 * RT-hook 通讯逻辑移植层
 * 来源：RT-hook_ioctl 1.1（内嵌模块逆向，见 docs/RT-hook通讯逻辑逆向与移植.md）
 *
 * RT 的做法：
 *   1. 用一段可执行内存生成绝对跳转（ldr x16,#8 / br x16 / .quad target）
 *   2. 把目标函数入口改成跳转（文本改写，必要时 stop_machine + fixmap）
 *   3. 分发函数里按 fd 编码取操作码
 *   4. CFI 内核上另做 bypass（5.x 改 __cfi_check 表，6.x 改 __kcfi_typeid_）
 *   5. 版本差异：5.x 有 .cfi_jt 跳板，6.x 用 KCFI，无跳板
 */

int  rthook_install_ioctl(void);
void rthook_remove_ioctl(void);
int  rthook_state(void);
const char *rthook_engine_name(void);

#endif
