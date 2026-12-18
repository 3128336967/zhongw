# PUBG Mobile 内存读写 / 硬件断点检测专项

更新：2026-12-19。本文是 [README.md](README.md) 的续篇，聚焦 PUBG Mobile /
和平精英（含 ACE、ColorOS SecureGuard）在“内存读写”和“断点”两条线上的
检测面，以及 QM 当前实现和仍未覆盖的边界。

## 1. 内存读写检测

### 1.1 公开资料中的两个层面

1. **用户态可见的读写接口**：`ptrace`、`/proc/<pid>/mem`、
   `process_vm_readv/writev`、`process_vm_*` 被反作弊监控。PUBG 内核辅助
   的公开逆向分析明确指出：不走 `process_vm_readv`，改为手工遍历 AArch64
   页表，再通过 `ioremap_cache` / 线性映射直接访问物理页，这条路径可以绕开
   上述 API 级监控。
2. **内核侧副作用**：同一篇分析给出的反检测建议包括监控
   `misc_register` / `cdev_add`、扫描 `/dev`、检测 **指向用户物理页的
   ioremap 调用**、以及内核模块完整性。也就是说，物理直读并不是“绝对无痕”：
   如果反作弊内核模块 hook 了 `ioremap_page_range` / `vmap` 等映射路径，
   每页建立临时映射本身就可能成为特征。

### 1.2 QM 当前路径

- `OP_READ_MEM` / `OP_WRITE_MEM` / batch 最终走
  `read_process_memory` / `write_process_memory` → `__read_mm` / `__write_mm`：
  - 按目标进程 `mm` 的页表 `translate_linear_address()` 得到物理页；
  - 用 `QM_map_phys()` 取内核虚拟地址，再 `copy_to_user`/`copy_from_user`
    或 `memcpy`；
  - 不走 `process_vm_readv`、不走 `/proc/<pid>/mem`、不走
    `access_process_vm`。
- 本次优化把 `QM_map_phys()` 从每页
  `get_vm_area_caller(VM_IOREMAP) + ioremap_page_range + vunmap`
  改成 **TTBR1 线性映射 `__va(pa)` 直接访问**：
  - 目标是 RAM 页，`QM_pa_is_ram()` 已在入口拒绝非 RAM；
  - 不再为目标用户物理页建立 `VM_IOREMAP` vmalloc 映射，减少
    `ioremap`/`vmap` 侧信道和每页映射开销；
  - `g_map_slots` 等页表遍历缓存改用 `addr` 判断有效，适配线性映射返回
    `area = NULL` 的情况。
- `vmrw.c` 的“物理直读/直写”原先错误地调用只认 TTBR1 内核高半区的
  `QM_va_to_pa()`，对用户 VA 总是回退；本次改为按目标 `mm` 的
  `translate_linear_address()`，并走线性映射。
- 读/写前检查 `QM_pa_is_user_data` / `QM_pa_may_write`，避免页表页、
  reserved 页和不可写页。
- 写路径增加 COW 处理：`__write_mm` 对**私有映射**的只读 PTE 调用
  `handle_mm_fault(FAULT_FLAG_WRITE | FAULT_FLAG_REMOTE)` 完成内核原生
  写时复制，再按新 PTE 物理直写；不经过 `get_user_pages_remote`。
  - 可写私有 COW 页和 file-backed 只读代码/rodata 私有页都走这条路；
    `handle_mm_fault` 本身不做 `do_user_addr_fault` 的 `VM_WRITE` 检查，
    新 PTE 是否可写仍由 `maybe_mkwrite(vma)` 按 VMA 权限决定。
  - 共享映射（`VM_SHARED`）和只读匿名映射（本来就是私有页）不走 COW。
  - 对 `VM_EXEC` VMA 的写入在物理写后追加 `dc cvau` + 全局 `ic ialluis`，
    让目标线程看到新指令。
  - `chan_shared` 的共享页 pin 改为同样的 `handle_mm_fault` + PTE
    `get_page()` 路径。

### 1.3 仍未覆盖的内存面

- **COW / 文件页共享**：`__write_mm` 现在对私有映射（含只读文件映射的
  代码/rodata）的只读 PTE 先走 `handle_mm_fault(FAULT_FLAG_WRITE |
  FAULT_FLAG_REMOTE)` COW，file-backed page cache 不再被私有映射写改到。
  共享映射仍是真实共享写（不走 COW）。目标自己仍可对自己映射做 CRC/异常
  检查发现内容变化；需要不改代码时用 `ptedbg`/PTE 断点。
- **`get_user_pages_remote`**：QM 核心内存路径、`chan_shared`、`ace` 包名
  读、`pagehook`、`QM_shadow_attach` 已不再使用 GUP；`QM_patch_process_code`
  已删除。`handle_mm_fault` 仅用于 COW，不经过 GUP。反作弊若 hook
  `handle_mm_fault` 或 `get_user_pages`，仍需真机验证。
- **`ghost` 现在是无 VMA 映射**：`ghost.c` 改为复用仓库内参考实现
  `kernel/ext/arm64_ghost/arm64_ghost_region.h`，在目标 VMA 空洞里直接补齐
  页表并安装只读可执行末级 PTE（`PTE_RDONLY|PTE_USER`，不设 UXN），物理页
  由模块分配；不再 `vm_mmap`/`QM_map_exec_page_in`，也不再需要 ACE 的
  ghost VMA 区间过滤（该过滤已删除）。
  - `/proc/<pid>/maps`、`smaps`、`numa_maps`、`find_vma()`、`mincore()`
    看不到该区域；
  - 销毁时只清仍指向本模块物理页的 PTE，再刷新 TLB、释放页、mmput；
  - ACE 对 `pagemap_read` 加 kretprobe：读目标 mm 的 `/proc/<pid>/pagemap`
    时，把 ghost 页对应的 8 字节项清零（ACE_F_MAPS 开启且符号可解析时），
    因此 pagemap 看不到 ghost 页的 present/PFN；
  - 直接检查页表（另一个内核模块/页表遍历）仍能看到 present PTE；
    页表安装到 VMA 空洞后，目标进程未来 `mmap` 仍可能复用到该空洞，需由
    上层避免/重新检查；
  - `ptedbg` 主路径使用内核模拟器，不依赖 user trampoline。
- **`ace.c` 的包名读取**：原先用 `access_process_vm(task, arg_start, ...,
  FOLL_FORCE)` 读目标命令行；本轮已改为 `QM_read_process_va(mm, arg_start,
  ...)` 的目标 mm 物理读路径，不再调用 `access_process_vm`。
- **自读/自写路径**：目标与当前进程相同时走 `QM_self_read/write()` 的
  `copy_from_user`/`copy_to_user`，不是物理页路径；自写命中 `VM_EXEC`
  VMA 时补 `QM_flush_user_exec()`（内核别名 `dc cvau` + 全局 `ic ialluis`）。
- **内存 CRC/完整性校验**：反作弊可以对自己的 `.text` 或关键数据做哈希，
  任何写入都会被发现。QM 的 `ptedbg`/`clonebp`/PTE 断点可以不修改代码，
  但数据修改本身仍需结合业务逻辑规避，不能靠“物理读写”消除哈希差异。
- **DMA/HIT1.4**、CPU 虚拟化监控、内存加密等更底层方案不在 QM 的可控范围；
  公开资料也把 DMA 检测和行为分析列为独立方向。

## 2. 硬件断点检测

### 2.1 公开的“五步查房”

公开分析把抗反作弊硬件断点的检测总结为五步（`PTRACE_GETREGSET` /
`NT_ARM_HW_BREAK`、`perf_event_open`）：

1. 用 `ptrace(PTRACE_GETREGSET, tid, NT_ARM_HW_BREAK/WATCH)` 直读调试寄存器；
2. 一次写满 6 个槽位，检查是否被提前占用；
3. 写后再读，检查读写一致性；
4. 把槽位写满 + 1（7 个），检查是否返回 `-ENOSPC`；
5. 用 `perf_event_open` 安装一个真实断点并主动触发，检查是否被全局 hook。

对应结论是：只在用户态改 syscall 或全局吞掉 `ptrace` 返回值会破坏
`perf`/`ptrace` 的一致性；正确做法是给每个 TID 维护“虚拟调试寄存器账本”，
让反作弊看到它自己写的断点，而 QM 的真实断点留在硬件上；同时不能拦
`perf_event_open`。

### 2.2 QM 当前实现

- **PTE 断点**：`ptedbg`（UXN 执行断点 + 内核 `emo_vm` 重放）和 `clonebp`
  不改代码、不占硬件调试寄存器，因此不会被这五步的调试点名；它们的主要
  面是页表权限/异常时序、`ptrace` 之外的异常检测和 PTE 可见性。
- **`IPIBP` 硬件断点**：通过 `dbgbvr/bcr` 直接写每个 CPU 的调试寄存器，
  是会被五步检测命中的旧路径。本次加入：
  - 在 `__arm64_sys_ptrace` 上挂一个 kretprobe，仅处理
    `PTRACE_GETREGSET/SETREGSET` + `NT_ARM_HW_BREAK/WATCH`；
  - **SET**：把用户请求保存到按 TID 的账本，然后把用户 `dbg_regs[]` 清零
    再交给内核，真实硬件断点不被改写；
  - **GET**：让内核先填真实值，返回前用账本覆盖 `dbg_regs[]`，保留内核
    返回的 `dbg_info`；
  - 超过 CPU 实际断点槽位数量时返回 `-ENOSPC`；
  - 不拦 `perf_event_open`；反作弊自己的主动触发测试继续走真实硬件；
  - 账本按 TID 保存 64 组，目标退出/解绑时清理；模块参数
    `ptrace_hide=0` 可关闭整套伪装。
- **槽位上限**：`IPIBP` 原先允许 16 个槽位并会写 `dbgbvr6..15`；现在按
  `ID_AA64DFR0_EL1.BRPs` / `WRPs` 读取物理上限并拒绝越界槽位，避免写到
  未实现的调试寄存器。`IPIBP_MAX_POINTS=16` 保留 ABI，但实际槽位以硬件
  上限为准。
- **per-TID/perf 新路径（rsv != 0）**：保留旧的全局 `rsv=0` 模式，同时
  新增按目标 TID 的硬件断点/观察点：
  - 请求字段 `rsv=tid`，`ctl` 高字节编码类型 `X/R/W/RW` 与长度
    `1/2/4/8`；使用 `register_user_hw_breakpoint` + 自定义 perf overflow
    handler，不再写全 CPU 原始调试寄存器；
  - 命中只记录 `hits/last_pc`，不走 `ptrace_hbptriggered`，不会给目标线程
    注入 SIGTRAP；
  - `IPIBP` 的 `X` 用于执行断点，`R/W/RW` 用于内存读/写/读写观察点。
  - 目标退出、解绑、模块卸载时统一注销；全局 `IPIBP` 槽位数仍受
    BRPs/WRPs 限制。
  - 用户头文件新增 `ipibp_set_tid/enable_tid/disable_tid/clear_tid/
    query_tid`；并修复旧 `ipibp_query()` 把输出缓冲区当请求缓冲区传递的
    ABI 错误（改用 req/stat union）。

### 2.3 仍未处理

- 旧全局 `IPIBP`（`rsv=0`）仍走全 CPU 原始调试寄存器，命中时仍会走原生
  `do_debug_exception` 并可能给目标线程 SIGTRAP；新的 per-TID 模式
  （`rsv=tid`）已改用 `register_user_hw_breakpoint`，执行/读/写观察点都
  不再使用原始调试寄存器。PUBGM 场景应优先使用 per-TID 模式；旧全局限定
  只保留兼容。
- `perf_event_open` 的槽位竞争：如果 QM 的硬件断点占满物理槽位，反作弊
  自己的 `perf_event_open` 可能失败；这需要 QM 限制自身槽位或让
  `perf` 测试走虚拟路径。
- 反作弊也可能用 `ptrace(PTRACE_GETREGSET, NT_ARM_HW_BREAK)` 之外的方式
  检查调试状态，例如 `TracerPid`、SIGTRAP、`/proc`、内核日志和
  `perf` 计数；QM 目前只覆盖了上面明确列出的硬件调试寄存器读写。
- `ptedbg`/`clonebp` 不占调试寄存器，但它们需要内核模拟器和 PTE 权限；
  反作弊若检查异常时序、页表权限或内核模拟器本身，仍需真机验证。

## 3. 验证与本轮进度

- 代码修改通过 13 个内核版本编译目标、flasher 及主机内存解包自检后才会
  作为新产物交付；当前运行时验证仍受无 Android 实机 insmod 环境限制。
- 发布前应至少真机验证：PUBGM 启动/对局中读内存、对关键函数下 `ptedbg`
  执行断点、per-TID IPIBP 执行/读/写观察点命中与 SIGTRAP/反作弊五步检查、
  `/proc/maps`、`/proc/inte_*` 行为。
- 公开资料：
  - https://bbs.kanxue.com/thread-290718-1.htm （ptrace 硬件断点五步查房、
    虚拟调试寄存器账本、PTE/硬件断点无痕 Hook）
  - https://www.52pojie.cn/thread-2115015-1-1.html （PUBG 内核辅助物理内存
    读取、`process_vm_readv` 规避、ioremap/GUP/设备注册检测面）
  - https://intl.anticheatexpert.com/doc-center/ecc4ee0698b384417c487fa672638a0416e2c99a
    （ACE 文档分类）
  - https://nkbe.top/posts/oplus-kernel-security-check/?lang=zh_CN
    （ColorOS SecureGuard 系统调用表/ko 哈希检测）
