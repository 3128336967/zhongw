#ifndef _CHAN_SHARED_H_
#define _CHAN_SHARED_H_

/*
 * 共享页通讯（移植自 lsnbm/Linux-android-arm64 的 request_obj 方案）
 *
 * 与 ioctl / netlink / prctl 全部无关：
 *   1. 用户态在固定虚拟地址放一页请求结构（默认 0x2025827000）
 *   2. 内核按目标 VMA/PTE 拿到该页并长期持有（COW 页先经 handle_mm_fault）
 *   3. 两个内核线程（连接线程 + 调度线程）按 comm 找进程、轮询标志位
 *   4. 请求：req->kernel=1 表示内核有活；内核处理完写 status，置 req->user=1
 *
 * 优点：不碰 sys_call_table、不挂 kprobe、不依赖 CFI 元数据，
 *       所以不存在"装不上 hook / init 不执行 / CFI 校验失败"这些坑。
 */

#include <linux/types.h>
#include <linux/version.h>

#define QM_CHAN_MAGIC_OP	0x57480100u	/* op 基址，和旧 ioctl op 区分 */

/* 子操作（用户态填 req->op） */
enum QM_req_op {
	WREQ_NONE = 0,
	WREQ_VMEM_READ,		/* 读当前连接客户端内存 */
	WREQ_VMEM_WRITE,	/* 写当前连接客户端内存 */
	WREQ_VMEM_INFO,		/* 模块基址等 */
	WREQ_TOUCH_DOWN,
	WREQ_TOUCH_MOVE,
	WREQ_TOUCH_UP,
	WREQ_IOCTL_OP,		/* 透传旧 OP_* 操作码 */
	WREQ_EXIT,
};

struct QM_vmemrw {
	u64 addr;		/* 目标虚拟地址 */
	u64 buf;		/* 用户态缓冲区 */
	u64 size;
};

/* 请求页布局：固定 4KB，首 64 字节是控制区 */
/*
 * 注意：不要加 __packed。字段布局本身固定为 64 字节且天然对齐；一旦标成
 * packed，编译器会认为这些 int 成员可能未对齐，把 __atomic_load_n /
 * __atomic_store_n 降级成对 __atomic_load_4 / __atomic_store_4 的外部调用。
 * 内核没有这两个符号，模块会在 insmod 时报 Unknown symbol 并整体加载失败。
 */
struct QM_chan_req {
	volatile int kernel;	/* 用户态置 1：有请求 */
	volatile int user;	/* 内核置 1：已完成 */
	volatile int op;
	volatile int status;
	int tgid;		/* 保留 ABI；内核以已连接 task/mm 为准 */
	u32 rsv;
	struct QM_vmemrw rw;
	u64 arg0;		/* 透传参数 */
	u64 arg1;
};

struct QM_chan_info {
	u64 page_va;		/* 用户态请求页地址 */
	int  tgid;
	int  alive;
};

/* 启动/停止共享页通道 */
int  QM_chan_shared_start(void);
void QM_chan_shared_stop(void);
int  QM_chan_shared_state(void);
void QM_chan_shared_info(struct QM_chan_info *out);

#endif
