# PUBG Mobile / 和平精英检测调研与 QM 对应措施

更新：2026-12-19。以下为公开资料解读 + 当前 QM 代码落地情况。

内存读写（物理页路径/ioremap/GUP）与硬件断点（ptrace 调试寄存器五步检查/
perf_event）专项见 [PUBGM-memory-breakpoint.md](PUBGM-memory-breakpoint.md)。

## 1. 最直接的 OEM 检测：ColorOS `oplus_kernel_security_check`

一加/OPPO ColorOS 的内核 SecureGuard 模块（`oplus_secure_guard_new`）包含
`vendor/oplus/kernel/secureguard/gki2.0/rootguard_new/oplus_kernel_security_check.c`，
文件头写明「和平精英需求-内核完整性检测，包括系统调用表劫持检测和 ko 完整性检测」。

公开源码显示：

- **系统调用表检测**：模块 init 时对 `sys_call_table` 的函数指针数组做一次
  SHA-256，之后每小时重算一次；不一致会在 `/proc/inte_systbl` 记录事件。
  只比较表里的函数指针，**不检查函数本体**，所以 inline hook / rethook
  不会触发这一项；**改写 sys_call_table 的表钩子会触发**。
- **ko 加载检测**：在 `load_module` 上挂 kretprobe，对加载镜像做 SHA-256：
  - 名单里没有该模块名 → 记「未知模块」；
  - 有名单但哈希不一致 → 记「被篡改」；
  - 名单由系统进程 `oplus_kohashpro`（euid 1000）写入，模块必须等
    `oplus_kohashpro` 写 `/proc/inte_status=1`（`boot_stage=BOOT_COMPLETE`）
    后才会真正检查哈希。
- 事件通过 `/proc/inte_ko`（0664，world-readable）和 `/proc/inte_systbl`
  （0664）暴露；最多每类保留 10 条。`/proc/inte_ko` 的写入接口只接受
  `oplus_kohashpro` 的请求。
- 该检测模块属于 `oplus_secure_guard_new`，不是腾讯 ACE 的 `inte` 模块；
  ColorOS 17 上可用早期 `rmmod` 去掉 SecureGuard（参考 kayro-secureguard-lite），
  但系统可能重载，且属于可选、较高风险操作。

### 对 QM 的直接结论

1. **不要用 `hook_engine=3`（sys_call_table）**，除非明确不在 ColorOS 的
   和平精英专项检测范围内。QM 默认 `hook_engine=4`，走
   rethook → inline → kretprobe，不改 sys_call_table；`inline` 也不会被
   这一项检测识别。
2. **QM 作为未知 ko 加载**：如果 `boot_stage=1` 后加载，`load_module`
   会记录 `QM.ko` 为未知模块。最稳的是在 `post-fs-data`（`sys.boot_completed=0`）
   加载，即本目录脚本的用途。
3. 如果无法早期加载，`/proc/inte_ko` 里的 unknown 事件仍会被记录，但 QM
   已把 `/proc/inte_ko`、`/proc/inte_systbl` 对普通应用 UID 隐藏，游戏
   读不到这份事件（系统/`oplus_kohashpro` 仍可读写）。
4. QM 的 `modhide` 仍会从 `modules` 链表、`/sys/module` 摘除自己，
   避免 `/proc/modules`、`/sys/module` 和内核模块遍历看到 QM。

## 2. ACE 用户态常见检测面

ACE 官方文档把检测分为 Root、Game Modifier、Injection Attack、
Prevent Debugging、Hacking Tool、实时反作弊等类别。公开讨论中常见命中项：

- `/proc/<pid>/maps`、`/proc/<pid>/status`、`/proc/<pid>/task` 扫描；
  Frida、Xposed/Substrate、注入库、可疑匿名可执行内存。
- 进程名/文件名扫描：magisk、ksu、frida、gameguardian 等。
- `/proc/modules`、`/sys/module`、`/proc/kallsyms`、`/proc/self/mountinfo`
  等内核/root 痕迹。
- 包名与 root 文件：Magisk、KernelSU、APatch、SuperSU、Xposed/LSPosed、
  Frida、GameGuardian、模拟器、VirtualXposed 等。
- 调试：`TracerPid`、ptrace、seccomp、SIGTRAP 等。

QM 当前覆盖的是 **进程隐藏、文件目录/直接 proc lookups 隐藏、模块隐藏、
若干 PID 查询入口（pidfd_open/getpriority/CPU 时钟/cgroup/binder/fcntl）**。
**不覆盖** Magisk/KSU 挂载、包名、Frida map、/data/adb 直读、SELinux、
Root 文件直读等用户态 root 痕迹；这些需要另行处理，不能把 QM 当成完整
的 root 隐藏方案。

## 3. QM 本次新增/使用的规避点

- 默认不动 sys_call_table，`hook_engine` 说明已修正并标注 ColorOS 风险。
- `modhide`：模块从 `modules` 链表和 `/sys/module` 摘除。
- `/proc/inte_ko`、`/proc/inte_systbl`、`/proc/inte_status` 加入
  `oppo_procs` 默认名单，采用 **UID 过滤**：
  - euid < 10000（root/system/oplus_kohashpro 等）可见，允许系统写名单；
  - 普通应用 UID（如 PUBG/BGMI 的 10xxx）在 getdents、filldir、直接
    `proc_lookup` 都不可见。
- `/proc/oplus_*` 等原有项也改为只对普通应用 UID 隐藏，系统仍可访问。
- `proc_lookup` 直接访问隐藏文件时返回 `-ENOENT`，不再只依赖 readdir。
- 早期加载：见本目录 `QM_early_load.sh`。

## 4. 使用早期加载

1. 先正常手工刷一次，生成 `/data/local/tmp/QM.cfg`（脚本默认沿用上次配置）。
2. 由启动器准备授权 blob 到 `/data/local/tmp/QM.auth`（root 0600），或
   设置 `QM_AUTH` 环境变量。`QM_flash` 仍校验 `--auth`，本脚本不绕过授权。
3. Magisk：把 `QM_early_load.sh` 复制为
   `/data/adb/post-fs-data.d/00-qm-early.sh` 并 `chmod 755`；KernelSU：
   放进 `post-fs-data` 服务/initrc，在 `sys.boot_completed` 为 0 时执行。
4. 检查 `/data/local/tmp/qm_early.log`。如 `oplus_kernel_security_check`
   已经在 `boot_completed=1` 后运行，则早期窗口已错过。
5. 可选：`QM_RMMOD_SECUREGUARD=1` 会在加载前尝试非强制
   `rmmod oplus_secure_guard_new`；这会禁用 OEM SecureGuard，系统可能重载，
   与 PUBG 是否仍走其它检测无关，需自行验证稳定性。

## 5. 已知限制

- 晚期加载仍会触发 `load_module` 哈希，只是把 `/proc/inte_ko` 对普通应用
  隐藏；如果游戏通过特权 system 进程读取，隐藏不保证有效。
- 官方 `/proc/inte_*` 名字或 SecureGuard 支持随 OTA 变化，需用真机确认。
- 早期加载依赖启动器给出 auth blob 和合适的 post-fs-data 时机，需要真机验证。
- QM 不做 root 痕迹、Frida、挂载、包名隐藏；这些不在本次改动范围。
- PT 读/写断点仍返回 `-EOPNOTSUPP`，数据断点走 IPIBP。

## 6. 资料

- NkBe：一加内核开源，发现添加「和平精英」专项检测（CC BY-NC-SA 4.0）
  https://nkbe.top/posts/oplus-kernel-security-check/?lang=zh_CN
- OnePlusOSS `oplus_kernel_security_check.c`（分支
  `oneplus/mt6993_b_16.0_ace_6_ultra`）
  `vendor/oplus/kernel/secureguard/gki2.0/rootguard_new/oplus_kernel_security_check.c`
  https://github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_mt6993
- kayro-secureguard-lite（KernelSU 早期卸载 oplus_secure_guard_new，MIT）
  https://github.com/jeoor/kayro-secureguard-lite
- ACE Anti-Cheat Expert 文档中心
  https://intl.anticheatexpert.com/doc-center/ecc4ee0698b384417c487fa672638a0416e2c99a
