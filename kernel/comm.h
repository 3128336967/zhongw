#ifndef _COMM_H_
#define _COMM_H_
#include <linux/types.h>
extern bool g_QM_unloading;
#define QM_OP_BASE 0x574E0000
#define QM_HOOK_OPT 0x5744u
long QM_dispatch_ioctl(unsigned int cmd, unsigned long arg);
enum OPERATIONS
{
	OP_BIND         = QM_OP_BASE + 0x01,
	OP_UNBIND       = QM_OP_BASE + 0x02,
	OP_READ_MEM     = QM_OP_BASE + 0x03,
	OP_WRITE_MEM    = QM_OP_BASE + 0x04,
	OP_READ_BATCH   = QM_OP_BASE + 0x05,
	OP_WRITE_BATCH  = QM_OP_BASE + 0x06,
	OP_SET_MODE     = QM_OP_BASE + 0x07,
	OP_MODULE_BASE  = QM_OP_BASE + 0x08,
	OP_HIDE_FILE    = QM_OP_BASE + 0x09,
	OP_HIDE_PROCESS = QM_OP_BASE + 0x0A,
	OP_UNHIDE_ALL   = QM_OP_BASE + 0x0B,
	OP_KGSL_HIDE    = QM_OP_BASE + 0x0E,
	OP_KGSL_HOOK    = QM_OP_BASE + 0x0F,
	OP_STATS              = QM_OP_BASE + 0x33,
	OP_CLONEBP_SET          = QM_OP_BASE + 0x40,
	OP_CLONEBP_REMOVE       = QM_OP_BASE + 0x41,
	OP_CLONEBP_GET_CONFIG   = QM_OP_BASE + 0x42,
	OP_CLONEBP_GET_RECORDS  = QM_OP_BASE + 0x43,
	OP_CLONEBP_SET_RECORD   = QM_OP_BASE + 0x44,
	OP_CLONEBP_CLEAR_RECORDS= QM_OP_BASE + 0x45,
	OP_CLONEBP_REFRESH      = QM_OP_BASE + 0x46,
	OP_CLONEBP_TIMING       = QM_OP_BASE + 0x47,
	OP_CLONEBP_DEL          = QM_OP_BASE + 0x48,
	OP_CLONEBP_REARM        = QM_OP_BASE + 0x49,
	OP_ACE_SET              = QM_OP_BASE + 0x50,
	OP_ACE_QUERY            = QM_OP_BASE + 0x51,
	OP_PAGE_HOOK            = QM_OP_BASE + 0x57,
	OP_HOOK_VIEW            = QM_OP_BASE + 0x58,
	OP_PAGEHOOK_STAT        = QM_OP_BASE + 0x59,
	OP_MEM_ALLOC            = QM_OP_BASE + 0x5A,
	OP_MEM_FREE             = QM_OP_BASE + 0x5B,
	OP_MODULE_HIDE          = QM_OP_BASE + 0x60,
	OP_MODULE_SHOW          = QM_OP_BASE + 0x61,
	OP_MODULE_STATE         = QM_OP_BASE + 0x62,
	OP_DIAG                 = QM_OP_BASE + 0x63,
	OP_PARAS_STATE          = QM_OP_BASE + 0x64,
	/* 通道能力探测/绑定隐藏开关（不依赖 sysfs，模块隐藏后也可用） */
	OP_CHAN_INFO            = QM_OP_BASE + 0x65,
	OP_HIDE_MASK            = QM_OP_BASE + 0x66,
	OP_TOUCH                = QM_OP_BASE + 0x70,
	OP_TOUCH_STATUS         = QM_OP_BASE + 0x71,
	OP_KSGYRO_SETUP         = QM_OP_BASE + 0x73,
	OP_KSGYRO_MOTION        = QM_OP_BASE + 0x74,
	OP_KSGYRO_GET           = QM_OP_BASE + 0x75,
	OP_KSGYRO_DISABLE       = QM_OP_BASE + 0x76,
	OP_UDP_INIT             = QM_OP_BASE + 0x77,
	OP_UDP_READ             = QM_OP_BASE + 0x78,
	OP_UDP_STOP             = QM_OP_BASE + 0x79,
	OP_UXN                  = QM_OP_BASE + 0x7A,
	OP_IPIBP                = QM_OP_BASE + 0x80,
	/* 双页表断点（DPTDBG）：UXN/RO 影子页 + arm64 模拟器重放 */
	OP_PT_ADD               = QM_OP_BASE + 0x90,
	OP_PT_DEL               = QM_OP_BASE + 0x91,
	OP_PT_CLEAR             = QM_OP_BASE + 0x92,
	OP_PT_QUERY             = QM_OP_BASE + 0x93,
	OP_PT_TRACK_SET         = QM_OP_BASE + 0x94,
	/* ETMDBG（硬件追踪，TRBE）：不改页表也不改调试寄存器 */
	OP_ETM_START            = QM_OP_BASE + 0xA0,
	OP_ETM_STOP             = QM_OP_BASE + 0xA1,
	OP_ETM_READ             = QM_OP_BASE + 0xA2,
	OP_ETM_STAT             = QM_OP_BASE + 0xA3,
	/* 影子页迁移 */
	OP_GHOST_RESERVE        = QM_OP_BASE + 0xB0,
	OP_GHOST_WRITE          = QM_OP_BASE + 0xB1,
	OP_GHOST_INFO           = QM_OP_BASE + 0xB2,
	OP_GHOST_DESTROY        = QM_OP_BASE + 0xB3,
	/* 虚拟触控输入 */
	OP_VINPUT_INIT          = QM_OP_BASE + 0xB8,
	OP_VINPUT_EVENT         = QM_OP_BASE + 0xB9,
	OP_VINPUT_ACTIVE        = QM_OP_BASE + 0xBA,
};
#define QM_CHAN_INFO_MAGIC 0x514D0007u
enum READ_MODE
{
	MODE_FAST = 0,
	MODE_SAFE = 1,
};
typedef struct _COPY_MEMORY
{
	pid_t pid;
	uintptr_t addr;
	void *buffer;
	size_t size;
} COPY_MEMORY, *PCOPY_MEMORY;
typedef struct _MODULE_BASE
{
	pid_t pid;
	char *name;
	uintptr_t base;
} MODULE_BASE, *PMODULE_BASE;
typedef struct _BATCH_ITEM
{
	uintptr_t addr;
	size_t size;
	void *buffer;
} BATCH_ITEM, *PBATCH_ITEM;
typedef struct _BATCH_REQUEST
{
	uint32_t count;
	uint32_t reserved;
	BATCH_ITEM items[];
} BATCH_REQUEST, *PBATCH_REQUEST;
typedef struct _MODE_REQUEST
{
	uint32_t mode;
} MODE_REQUEST, *PMODE_REQUEST;
#define MMAP_PID_SHIFT   32
#define MMAP_OFF_MASK    0xFFFFFFFFULL
#define QM_NL_MAGIC 0x574E4C31u
typedef struct _QM_NL_MSG
{
	uint32_t magic;
	uint32_t op;
	uint64_t arg;
	int64_t  result;
} QM_NL_MSG, *PQM_NL_MSG;
#define CLONEBP_MAX_POINTS   16
#define CLONEBP_RECORD_MAX   256
typedef struct _CLONEBP_TIMING_CONFIG
{
	uint32_t mode;
	uint32_t target_ns;
	uint32_t jitter_ns;
	uint32_t bailout_max;
	uint64_t cost_ns;
	uint64_t pad_ns;
	uint64_t evt_cnt;
	uint32_t reserved[2];
} CLONEBP_TIMING_CONFIG, *PCLONEBP_TIMING_CONFIG;
#define CLONEBP_MAX_PAGES    64
#define CLONEBP_PATCH_MAX    16
#define CLONEBP_REG_MAX      8
#define CLONEBP_FREG_MAX     8
#define CLONEBP_BRK_IMM_BASE 0x1000
#define FREG_WIDTH_S  0
#define FREG_WIDTH_D  1
#define FREG_WIDTH_Q  2
#define CLONEBP_MODE_LOG     0
#define CLONEBP_MODE_REWRITE 1
#define CLONEBP_F_ONESHOT    0x1
#define CLONEBP_F_KEEP_ORIG  0x2
#define CLONEBP_F_NO_FLUSH   0x4
enum CLONEBP_STAT_IDX
{
	CLONEBP_ST_IFAULT_IN = 0,
	CLONEBP_ST_DFAULT_IN = 1,
	CLONEBP_ST_BRK_HIT   = 2,
	CLONEBP_ST_TLB_FLUSH = 3,
	CLONEBP_ST_CLONE_OK  = 4,
	CLONEBP_ST_CLONE_FAIL= 5,
	CLONEBP_ST_MAX       = 6,
};
typedef struct _CLONEBP_POINT_CONFIG
{
	uint64_t addr;
	uint32_t mode;
	uint32_t reg_base;
	uint32_t reg_mask;
	uint32_t flags;
	uint64_t reg_val[CLONEBP_REG_MAX];
	uint32_t imm;
	uint32_t patch_len;
	uint8_t  patch[CLONEBP_PATCH_MAX];
	uint32_t freg_base;
	uint32_t freg_mask;
	uint32_t freg_val[CLONEBP_FREG_MAX];
	uint32_t freg_width;
	uint64_t freg_val64[CLONEBP_FREG_MAX];
	uint64_t freg_val64_hi[CLONEBP_FREG_MAX];
	uint32_t fpcr_mask;
	uint32_t fpcr_val;
	uint64_t tpidrro_val;
	uint64_t tpidrro_mask;
} CLONEBP_POINT_CONFIG, *PCLONEBP_POINT_CONFIG;
typedef struct _CLONEBP_SET_REQUEST
{
	uint32_t pid;
	uint32_t point_count;
	CLONEBP_POINT_CONFIG points[];
} CLONEBP_SET_REQUEST, *PCLONEBP_SET_REQUEST;
typedef struct _CLONEBP_RECORD
{
	uint64_t trigger_pc;
	uint64_t hit_addr;
	uint32_t hits;
	uint32_t reserved;
	uint64_t regs[33];
} CLONEBP_RECORD, *PCLONEBP_RECORD;
typedef struct _CLONEBP_SLOT_REQUEST
{
	uint32_t pid;
	uint32_t slot;
} CLONEBP_SLOT_REQUEST, *PCLONEBP_SLOT_REQUEST;
typedef struct _CLONEBP_SET_RECORD_REQUEST
{
	uint32_t pid;
	uint32_t point_index;
	CLONEBP_POINT_CONFIG point;
} CLONEBP_SET_RECORD_REQUEST, *PCLONEBP_SET_RECORD_REQUEST;
typedef struct _CLONEBP_CONFIG
{
	uint32_t active_count;
	uint32_t shadow_pages;
	uint64_t faults_in_i;
	uint64_t faults_in_d;
	uint64_t brk_hits;
	uint64_t tlb_flushes;
	uint64_t clone_ok;
	uint64_t clone_fail;
	uint32_t reserved[2];
} CLONEBP_CONFIG, *PCLONEBP_CONFIG;
typedef struct _CLONEBP_RECORDS_REQUEST
{
	uint32_t point_index;
	uint32_t start_index;
	uint32_t capacity;
	uint32_t reserved;
	CLONEBP_RECORD *records;
	uint32_t *count_out;
} CLONEBP_RECORDS_REQUEST, *PCLONEBP_RECORDS_REQUEST;
#define ACE_F_MAPS     (1u << 0)
#define ACE_F_MODS     (1u << 1)
#define ACE_F_KSYM     (1u << 2)
#define ACE_F_TRACERP  (1u << 3)
#define ACE_F_FS       (1u << 4)
#define ACE_F_COMM     (1u << 5)
#define ACE_F_PORT     (1u << 6)
#define ACE_F_PROP     (1u << 7)
#define ACE_F_FD       (1u << 8)
#define ACE_F_SMAPS    (1u << 9)
#define ACE_F_MASK     0x3FFu
typedef struct _ACE_STAT
{
	uint32_t tgid;
	uint32_t features;
	uint64_t maps_drop;
	uint64_t mod_drop;
	uint64_t ksym_drop;
	uint64_t tracerp_hide;
	uint64_t fs_drop;
	uint64_t comm_drop;
	uint64_t port_drop;
	uint64_t smaps_drop;
	uint64_t fd_drop;
	uint64_t prop_hit;
} ACE_STAT, *PACE_STAT;
typedef struct _ACE_SET_REQUEST
{
	uint32_t tgid;
	uint32_t features;
	uint32_t verbose;
	uint32_t inte;
} ACE_SET_REQUEST, *PACE_SET_REQUEST;
#define ACE_QUERY_STAT       1
#define ACE_QUERY_FEATURES   2
#define ACE_QUERY_PKGNAME    3
#define ACE_PKGNAME_MAX      256
#define PAGE_HOOK_REMOVE     0U
#define PAGE_HOOK_INSTALL    1U
#define PAGE_HOOK_PATCH_MAX  256U
typedef struct _PAGE_HOOK_REQUEST
{
	int32_t  pid;
	uint32_t action;
	uint64_t address;
	uint64_t patch_buffer;
	uint32_t patch_size;
	uint32_t flags;
} PAGE_HOOK_REQUEST, *PPAGE_HOOK_REQUEST;
#define PAGE_HOOK_VIEW_DATA  0U
typedef struct _HOOK_VIEW_REQUEST
{
	int32_t  pid;
	uint32_t view;
	uint64_t address;
} HOOK_VIEW_REQUEST, *PHOOK_VIEW_REQUEST;
typedef struct _ACE_QUERY_REQUEST
{
	uint32_t cmd;
	uint32_t pid;
	uint32_t reserved0;
	uint32_t reserved1;
	ACE_STAT stat;
	uint32_t features;
	char     pkgname[ACE_PKGNAME_MAX];
} ACE_QUERY_REQUEST, *PACE_QUERY_REQUEST;
#define PAGEHOOK_STAT_MAX_PAGES 16
typedef struct _PAGEHOOK_PAGE_INFO
{
	uint64_t va;
	uint32_t state;
	uint32_t pad;
	uint64_t ifault;
	uint64_t dfault;
} PAGEHOOK_PAGE_INFO;
typedef struct _PAGEHOOK_STAT
{
	uint32_t page_cnt;
	uint32_t page_cnt_used;
	uint64_t ifault;
	uint64_t dfault;
	uint64_t switch_cnt;
	uint64_t view_orig;
	PAGEHOOK_PAGE_INFO pages[PAGEHOOK_STAT_MAX_PAGES];
} PAGEHOOK_STAT, *PPAGEHOOK_STAT;
typedef struct _SHAREMEM_REQUEST
{
	int32_t  pid;
	uint32_t protection;
	uint64_t size;
	uint64_t target_address;
	uint64_t caller_address;
	uint64_t allocated_size;
} SHAREMEM_REQUEST, *PSHAREMEM_REQUEST;
/*
 * 唯一一份强定义在 entry.c。这里不能用 __attribute__((weak))：
 * 弱符号在 PIC 代码中会生成 GOT 重定位，而 arm64 模块加载器不支持
 * R_AARCH64_ADR_GOT_PAGE / R_AARCH64_LD64_GOT_LO12_NC，insmod 会报
 * "unsupported RELA relocation: 312"。
 */
extern char g_QM_diag_cb[192];
extern char g_QM_diag_ph[192];
extern char g_QM_diag_sm[192];
#define QM_DIAG_MAX 1024
typedef struct _PARAS_STATE
{
	int32_t  host;
	int32_t  hooks;
	uint64_t reqs;
	uint64_t bad;
	char     host_name[24];
} PARAS_STATE, *PPARAS_STATE;

typedef struct _PT_REQUEST
{
	int32_t  tgid;
	uint32_t kind;   /* 1=读(暂不支持) 2=写(暂不支持) 4=执行 */
	uint64_t va;
	uint64_t len;
} PT_REQUEST, *PPT_REQUEST;

typedef struct _PT_STAT
{
	int32_t  used;
	int32_t  tgid;
	uint64_t va;
	uint64_t len;
	uint32_t kind;
	uint32_t pad;
	uint64_t hits;
	uint64_t last_pc;
	uint64_t last_x0;
	uint64_t target_hits;
	uint64_t target_errors;
	uint64_t lr_mismatches;
	uint64_t last_target_lr;
	uint32_t armed;
	uint32_t pad2;
} PT_STAT, *PPT_STAT;

typedef struct _PT_TRACK_REQUEST
{
	int32_t  tgid;
	uint32_t active;
	uint64_t va;
	uint32_t freg_mask;
	/* 非0时只在 LR == va + lr_delta 的调用里写入追踪值；0=旧行为。 */
	uint32_t lr_delta;
	uint64_t freg_val64[3];
	/* 命中目标后继续模拟的调用者指令数，用于把返回值落盘/写栈。 */
	uint32_t post_insns;
	uint32_t pad2;
} PT_TRACK_REQUEST, *PPT_TRACK_REQUEST;

typedef struct _ETM_REQUEST
{
	int32_t  cpu;
	uint32_t pad;
	uint64_t start;
	uint64_t stop;
	uint64_t buf;
	uint64_t cap;
} ETM_REQUEST, *PETM_REQUEST;

typedef struct _ETM_STAT
{
	int32_t  active;
	int32_t  cpu;
	uint64_t start;
	uint64_t stop;
	uint64_t trace_size;
	uint64_t last_write;
	uint64_t last_pc;
	int32_t  status;
	int32_t  pad;
} ETM_STAT, *PETM_STAT;


/* 影子页迁移请求/状态 */
typedef struct _GHOST_REQUEST
{
	int32_t  tgid;
	uint32_t pad;
	uint64_t size;
	uint64_t near;
	uint64_t base;
	uint64_t buf;
} GHOST_REQUEST, *PGHOST_REQUEST;

typedef struct _GHOST_INFO
{
	int32_t  active;
	int32_t  tgid;
	uint64_t base;
	uint64_t size;
	uint64_t written;
	int32_t  status;
	int32_t  pad;
} GHOST_INFO, *PGHOST_INFO;

/* 虚拟触控请求 */
typedef struct _VINPUT_REQUEST
{
	int32_t  slots;
	int32_t  slot;
	int32_t  x;
	int32_t  y;
	int32_t  touching;
	int32_t  pad;
} VINPUT_REQUEST, *PVINPUT_REQUEST;

#endif
