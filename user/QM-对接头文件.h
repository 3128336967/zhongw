#ifndef QM_DRIVER_USER_H
#define QM_DRIVER_USER_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <atomic>
#include <thread>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <sys/syscall.h>


#define QM_OP_BASE 0x574E0000
#define QM_HOOK_OPT        0x5744u
#define QM_CHAN_FD         0x5745u
#define QM_RT_FD_BASE      0x5A0u
#define QM_RT_FD_PROBE     (QM_RT_FD_BASE + 0xFFu)
#define QM_CHAN_INFO_MAGIC 0x514D0007u

struct QM_rt_hdr {
	uint32_t pid;
	uint32_t pad;
	uint64_t a;
	uint64_t b;
	uint64_t c;
} __attribute__((packed));
#define QM_OP_IPIBP        0x574E0080u
#define IPIBP_MAX_POINTS     16
#define IPIBP_ACT_SET        0
#define IPIBP_ACT_ENABLE     1
#define IPIBP_ACT_DISABLE    2
#define IPIBP_ACT_CLEAR      3
#define IPIBP_ACT_QUERY      4
#define IPIBP_ACT_TRACK      5
#define IPIBP_ACT_TRACK_INFO 6
#define IPIBP_TRACK_MAGIC    0x49504250u
#define IPIBP_BCR_E          (1u << 0)
#define IPIBP_BCR_PMC        (0x2u << 1)
#define IPIBP_BCR_BAS_MATCH  (0x3u << 5)
/* per-TID 模式：rsv 作为 tid，ctl 高字节编码类型/长度；rsv=0 仍是旧全局模式 */
#define IPIBP_TYPE_SHIFT     28
#define IPIBP_TYPE_MASK      (0xFu << IPIBP_TYPE_SHIFT)
#define IPIBP_TYPE_X         0u
#define IPIBP_TYPE_R         1u
#define IPIBP_TYPE_W         2u
#define IPIBP_TYPE_RW        3u
#define IPIBP_LEN_SHIFT      24
#define IPIBP_LEN_MASK       (0xFu << IPIBP_LEN_SHIFT)
#define IPIBP_LEN_DEFAULT    0u
#define IPIBP_LEN_1          1u
#define IPIBP_LEN_2          2u
#define IPIBP_LEN_4          3u
#define IPIBP_LEN_8          4u

struct ipibp_req {
	uint32_t action;
	uint32_t slot;
	uint64_t addr;
	uint32_t ctl;
	uint32_t rsv;
} __attribute__((packed));

/* 不要加 packed：内核 kernel/ipibp.h 的 struct ipibp_stat 正常对齐，
 * 64 位下 sizeof=336；加 packed 会小 4 字节，ipibp_query() 会写穿缓冲区。 */
struct ipibp_stat {
	uint32_t cnt;
	uint32_t online;
	uint64_t hits[IPIBP_MAX_POINTS];
	uint64_t pc[IPIBP_MAX_POINTS];
	uint32_t enable[IPIBP_MAX_POINTS];
	uint32_t rsv;
};
static_assert(sizeof(ipibp_stat) == 336,
	      "ipibp_stat 必须与 kernel/ipibp.h 一致（64 位下 336 字节）");
#define QM_HOOK_FRAME_OP   0x574E00FEu
#define QM_CHAN_MAGIC      0x31465357u
#define QM_CHAN_VER        1u
#define QM_CHAN_MAC_LEN    8u
#define QM_CHAN_PROBE_OK   0x57434F4Eu
#define QM_HOOK_PROBE_OP   0x574E00FFu
#define QM_HOOK_PROBE_MAGIC 0x57434F4Eu

struct QM_chan_frame {
	uint32_t magic;
	uint8_t  ver;
	uint8_t  flags;
	uint16_t hdr_len;
	uint32_t op;
	uint32_t seq;
	uint32_t rsv;
	uint64_t arg;
	uint64_t ts;
	uint8_t  mac[QM_CHAN_MAC_LEN];
} __attribute__((packed));

/*
 * 通道 MAC 用到的 HMAC-SHA256，头文件内自包含实现，
 * 不再依赖任何外部函数。
 */
namespace qm_hmac_detail {

static inline uint32_t ror32(uint32_t x, int n)
{
	return (x >> n) | (x << (32 - n));
}

struct sha256_ctx {
	uint32_t h[8];
	unsigned long long len;
	uint8_t buf[64];
	uint32_t used;
};

static const uint32_t K256[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline void sha256_block(struct sha256_ctx *c, const uint8_t *p)
{
	uint32_t w[64], a, b, d, e, f, g, h, t1, t2, cc;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
		       ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
		uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
	for (i = 0; i < 64; i++) {
		uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
		t1 = h + S1 + ch + K256[i] + w[i];
		t2 = S0 + mj;
		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static inline void sha256_init(struct sha256_ctx *c)
{
	c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85; c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
	c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c; c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
	c->len = 0; c->used = 0;
}

static inline void sha256_update(struct sha256_ctx *c, const uint8_t *p, unsigned int n)
{
	c->len += n;
	while (n) {
		unsigned int take = 64 - c->used;
		unsigned int i;

		if (take > n) take = n;
		for (i = 0; i < take; i++) c->buf[c->used + i] = p[i];
		c->used += take; p += take; n -= take;
		if (c->used == 64) { sha256_block(c, c->buf); c->used = 0; }
	}
}

static inline void sha256_final(struct sha256_ctx *c, uint8_t *out)
{
	unsigned long long bits = c->len * 8;
	uint8_t pad[72];
	unsigned int padlen, i;

	pad[0] = 0x80;
	padlen = (c->used < 56) ? (56 - c->used) : (120 - c->used);
	for (i = 1; i < padlen; i++) pad[i] = 0;
	sha256_update(c, pad, padlen);
	for (i = 0; i < 8; i++) pad[i] = (uint8_t)(bits >> (56 - i*8));
	sha256_update(c, pad, 8);
	for (i = 0; i < 8; i++) {
		out[i*4]     = (uint8_t)(c->h[i] >> 24);
		out[i*4 + 1] = (uint8_t)(c->h[i] >> 16);
		out[i*4 + 2] = (uint8_t)(c->h[i] >> 8);
		out[i*4 + 3] = (uint8_t)(c->h[i]);
	}
}

static inline void hmac_sha256(const uint8_t *key, unsigned int klen,
			       const uint8_t *msg, unsigned int mlen,
			       uint8_t *out)
{
	uint8_t k[64], ipad[64], opad[64], inner[32];
	struct sha256_ctx c;
	unsigned int i;

	for (i = 0; i < 64; i++) k[i] = 0;
	if (klen > 64) {
		sha256_init(&c); sha256_update(&c, key, klen); sha256_final(&c, k);
	} else {
		for (i = 0; i < klen; i++) k[i] = key[i];
	}
	for (i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
	sha256_init(&c); sha256_update(&c, ipad, 64);
	sha256_update(&c, msg, mlen); sha256_final(&c, inner);
	sha256_init(&c); sha256_update(&c, opad, 64);
	sha256_update(&c, inner, 32); sha256_final(&c, out);
}

} // namespace qm_hmac_detail


#define QM_PARAS_MAGIC 0x534E4557u

enum QM_MODHIDE_STATE
{
	QM_MODHIDE_OFF  = 0,
	QM_MODHIDE_LIST = 1,
	QM_MODHIDE_FULL = 2,
};

enum QM_PARAS_MODE
{
	QM_PARAS_OFF    = 0,
	QM_PARAS_URING  = 4,
};

typedef struct _QM_PARAS_HDR
{
	uint8_t  m[4];
	uint32_t seq;
	uint32_t op;
	uint64_t arg;
	uint32_t sum;
} __attribute__((packed)) QM_PARAS_HDR, *PQM_PARAS_HDR;

static_assert(sizeof(QM_PARAS_HDR) == 24, "QM_PARAS_HDR 必须 24 字节");

static inline uint32_t QM_paras_sum(const QM_PARAS_HDR &h)
{
	return (uint32_t)(h.seq * 0x9E3779B1u) ^ h.op ^
	       (uint32_t)(h.arg >> 32) ^ (uint32_t)h.arg;
}

static inline void QM_paras_fill(QM_PARAS_HDR &h, uint32_t seq,
                                   uint32_t op, uint64_t arg)
{
	h.m[0] = (uint8_t)(QM_PARAS_MAGIC & 0xFF);
	h.m[1] = (uint8_t)((QM_PARAS_MAGIC >> 8) & 0xFF);
	h.m[2] = (uint8_t)((QM_PARAS_MAGIC >> 16) & 0xFF);
	h.m[3] = (uint8_t)((QM_PARAS_MAGIC >> 24) & 0xFF);
	h.seq = seq;
	h.op = op;
	h.arg = arg;
	h.sum = QM_paras_sum(h);
}

#define QM_OP_FIRST (QM_OP_BASE + 0x01)
#define QM_OP_LAST  (QM_OP_BASE + 0xFF)

#define QM_DEV_MISC  "/dev/QMc"
#define QM_DEV_NULL  "/dev/null"
#define QM_DEV_LOCAL "/data/data/%s/files/QMc"

#define MMAP_PID_SHIFT 32
#define MMAP_OFF_MASK  0xFFFFFFFFULL

enum OPERATIONS
{
	OP_BIND          = QM_OP_BASE + 0x01,
	OP_UNBIND        = QM_OP_BASE + 0x02,
	OP_READ_MEM      = QM_OP_BASE + 0x03,
	OP_WRITE_MEM     = QM_OP_BASE + 0x04,
	OP_READ_BATCH    = QM_OP_BASE + 0x05,
	OP_WRITE_BATCH   = QM_OP_BASE + 0x06,
	OP_SET_MODE      = QM_OP_BASE + 0x07,
	OP_MODULE_BASE   = QM_OP_BASE + 0x08,
	OP_HIDE_FILE     = QM_OP_BASE + 0x09,
	OP_HIDE_PROCESS  = QM_OP_BASE + 0x0A,
	OP_UNHIDE_ALL    = QM_OP_BASE + 0x0B,
	OP_KGSL_HIDE     = QM_OP_BASE + 0x0E,
	OP_KGSL_HOOK     = QM_OP_BASE + 0x0F,

	OP_KSGYRO_SETUP   = QM_OP_BASE + 0x73,
	OP_KSGYRO_MOTION  = QM_OP_BASE + 0x74,
	OP_KSGYRO_GET     = QM_OP_BASE + 0x75,
	OP_KSGYRO_DISABLE = QM_OP_BASE + 0x76,

	OP_STATS = QM_OP_BASE + 0x33,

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

	/* 双页表断点（DPTDBG）：影子页 UXN/RO + arm64 模拟器重放 */
	OP_PT_ADD               = QM_OP_BASE + 0x90,
	OP_PT_DEL               = QM_OP_BASE + 0x91,
	OP_PT_CLEAR             = QM_OP_BASE + 0x92,
	OP_PT_QUERY             = QM_OP_BASE + 0x93,
	OP_PT_TRACK_SET         = QM_OP_BASE + 0x94,
	/* ETMDBG：TRBE 硬件追踪，不改页表/调试寄存器 */
	OP_ETM_START            = QM_OP_BASE + 0xA0,
	OP_ETM_STOP             = QM_OP_BASE + 0xA1,
	OP_ETM_READ             = QM_OP_BASE + 0xA2,
	OP_ETM_STAT             = QM_OP_BASE + 0xA3,

	/* 影子页迁移 */
	OP_GHOST_RESERVE        = QM_OP_BASE + 0xB0,
	OP_GHOST_WRITE          = QM_OP_BASE + 0xB1,
	OP_GHOST_INFO           = QM_OP_BASE + 0xB2,
	OP_GHOST_DESTROY        = QM_OP_BASE + 0xB3,
	/* 虚拟触控 */
	OP_VINPUT_INIT          = QM_OP_BASE + 0xB8,
	OP_VINPUT_EVENT         = QM_OP_BASE + 0xB9,
	OP_VINPUT_ACTIVE        = QM_OP_BASE + 0xBA,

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
	OP_CHAN_INFO            = QM_OP_BASE + 0x65,
	OP_HIDE_MASK            = QM_OP_BASE + 0x66,

	OP_TOUCH                = QM_OP_BASE + 0x70,
	OP_TOUCH_STATUS         = QM_OP_BASE + 0x71,
	OP_UDP_INIT             = QM_OP_BASE + 0x77,
	OP_UDP_READ             = QM_OP_BASE + 0x78,
	OP_UDP_STOP             = QM_OP_BASE + 0x79,
	OP_UXN                  = QM_OP_BASE + 0x7A,
};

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

struct touch_event_req {
	int32_t  slot;
	int32_t  x;
	int32_t  y;
	int32_t  down;
};

#define TOUCH_STATUS_PATH_MAX 96
#define TOUCH_STATUS_COMM_MAX 16

struct touch_status {
	uint8_t  installed;
	uint8_t  last_reject_reason;
	uint16_t pad0;
	uint32_t patched_uid;
	uint64_t reject_uid_count;
	uint64_t reject_name_count;
	uint64_t reject_path_count;
	uint64_t reject_caps_count;
	char     patched_path[TOUCH_STATUS_PATH_MAX];
	char     patched_comm[TOUCH_STATUS_COMM_MAX];
	int32_t  abs_x_min;
	int32_t  abs_x_max;
	int32_t  abs_y_min;
	int32_t  abs_y_max;
	uint8_t  has_mt_slot;
	uint8_t  has_mt_tracking_id;
	uint8_t  has_btn_touch;
	uint8_t  pad1[5];
};

#define KS_GYRO_ABI_VERSION      1
#define KS_GYRO_SENSOR_TYPE_GYRO 4
#define KS_GYRO_API_AIDL         0
#define KS_GYRO_API_HIDL         1

struct ks_gyro_setup_req {
	uint32_t version;
	uint32_t convert_offset;
	uint32_t sensor_api;
	uint32_t result;
};

struct ks_gyro_motion_req {
	uint32_t x;
	uint32_t y;
	uint32_t enabled;
	uint32_t result;
};

/* 与 kernel/ks_abi.h 的 struct ks_gyro_state 保持一致（32 字节）。 */
struct ks_gyro_state {
	uint8_t  registered;
	uint8_t  motion_enabled;
	uint16_t sensor_api;
	uint32_t convert_offset;
	uint32_t raw_x_bits;
	uint32_t raw_y_bits;
	uint64_t captured_events;
	uint32_t result;
	uint32_t reserved;
};
static_assert(sizeof(ks_gyro_state) == 32,
	      "ks_gyro_state 必须与 kernel/ks_abi.h 一致（32 字节）");

#define UDP_CAP_MAX_PAYLOAD 2048
#define UDP_CAP_READ_MAX    32
#define UDP_CAP_RING        256
#define UDP_CAP_F_TRUNC     0x1

struct udp_cap_packet {
	uint32_t src_ip;
	uint32_t dst_ip;
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t payload_len;
	uint16_t flags;
	uint32_t sock_uid;
	uint64_t seq;
	uint64_t ts_ns;
	uint32_t reserved;
	uint8_t  payload[UDP_CAP_MAX_PAYLOAD];
};

struct udp_cap_init_req {
	int32_t  pid;
	uint32_t min_payload;
	uint32_t max_payload;
	uint32_t max_count;
	uint32_t captured;
	uint32_t overflow;
	uint32_t reserved;
};

struct udp_cap_read_req {
	uint32_t max_count;
	uint32_t out_count;
	uint64_t buf;
	uint64_t captured;
	uint64_t overflow;
	uint32_t reserved;
};

#define UXN_BIT  (1ULL << 54)
#define UXN_MARK (1ULL << 58)
#define UXN_ACTION_QUERY  0
#define UXN_ACTION_ARM    1
#define UXN_ACTION_DISARM 2
#define UXN_MAX_PAGES     16

struct uxn_request {
	int32_t  pid;
	uint32_t action;
	uint64_t addr;
	uint64_t orig_pte;
	uint32_t state;
	uint32_t reserved;
};

typedef struct _QM_MAP_STATS
{
	uint64_t reads;
	uint64_t hits;
	uint64_t misses;
	uint64_t evicts;
	uint64_t cached;
	uint64_t tr_hits;
	uint64_t tr_misses;
} QM_MAP_STATS, *PQM_MAP_STATS;

#define CLONEBP_MAX_POINTS   16   /* 与 kernel/clonebp_6.0.c 的 CB6_SLOTS 一致 */
#define CLONEBP_RECORD_MAX   256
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

#define CLONEBP_TIMING_BALANCE  (1u << 0)
#define CLONEBP_TIMING_JITTER   (1u << 1)
#define CLONEBP_TIMING_TARGET_MAX 200000u
#define CLONEBP_TIMING_BAILOUT_MIN 1u
#define CLONEBP_TIMING_BAILOUT_MAX 4096u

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
#define ACE_F_NONE     0u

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

#define PAGE_HOOK_REMOVE     0U
#define PAGE_HOOK_INSTALL    1U
#define PAGE_HOOK_PATCH_MAX  256U
#define PAGE_HOOK_VIEW_DATA  0U

typedef struct _PAGE_HOOK_REQUEST
{
	int32_t  pid;
	uint32_t action;
	uint64_t address;
	uint64_t patch_buffer;
	uint32_t patch_size;
	uint32_t flags;
} PAGE_HOOK_REQUEST;

typedef struct _HOOK_VIEW_REQUEST
{
	int32_t  pid;
	uint32_t view;
	uint64_t address;
} HOOK_VIEW_REQUEST;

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
} PAGEHOOK_STAT;

typedef struct _SHAREMEM_REQUEST
{
	int32_t  pid;
	uint32_t protection;
	uint64_t size;
	uint64_t target_address;
	uint64_t caller_address;
	uint64_t allocated_size;
} SHAREMEM_REQUEST;

static_assert(sizeof(PAGE_HOOK_REQUEST) == 32, "PAGE_HOOK_REQUEST 必须 32 字节");
static_assert(sizeof(HOOK_VIEW_REQUEST) == 16, "HOOK_VIEW_REQUEST 必须 16 字节");

#define QM_DIAG_MAX 1024

typedef struct _PARAS_STATE
{
	int32_t  host;
	int32_t  hooks;
	uint64_t reqs;
	uint64_t bad;
	char     host_name[24];
} __attribute__((packed)) PARAS_STATE;

static_assert(sizeof(PARAS_STATE) == 48, "PARAS_STATE 必须 48 字节");
static_assert(sizeof(SHAREMEM_REQUEST) == 40, "SHAREMEM_REQUEST 必须 40 字节");

class c_QM
{
public:

	int clonebp_set(uint32_t pid, const CLONEBP_POINT_CONFIG *points, uint32_t count)
	{
		CLONEBP_SET_REQUEST *req;
		size_t sz;
		int ret;

		if (!points || !count)
			return -1;
		sz = sizeof(*req) + (size_t)count * sizeof(*points);
		req = (CLONEBP_SET_REQUEST *)malloc(sz);
		if (!req)
			return -1;
		memset(req, 0, sz);
		req->pid = pid;
		req->point_count = count;
		memcpy(req->points, points, (size_t)count * sizeof(*points));
		ret = (int)xfer_impl(OP_CLONEBP_SET, (uintptr_t)req);
		free(req);
		return ret;
	}

	int clonebp_set(const CLONEBP_SET_REQUEST *req) { return xfer(OP_CLONEBP_SET, (uintptr_t)req); }
	int clonebp_remove() { return xfer(OP_CLONEBP_REMOVE, 0); }
	int clonebp_get_config(CLONEBP_CONFIG *out) { return out ? xfer(OP_CLONEBP_GET_CONFIG, (uintptr_t)out) : -1; }
	int clonebp_get_records(uint32_t idx, uint32_t start, CLONEBP_RECORD *recs, uint32_t cap, uint32_t *cnt)
	{
		CLONEBP_RECORDS_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.point_index = idx; r.start_index = start; r.capacity = cap;
		r.records = recs; r.count_out = cnt;
		return xfer(OP_CLONEBP_GET_RECORDS, (uintptr_t)&r);
	}
	int clonebp_clear_records(int32_t idx = -1) { return xfer(OP_CLONEBP_CLEAR_RECORDS, (uintptr_t)(int32_t)idx); }
	int clonebp_refresh() { return xfer(OP_CLONEBP_REFRESH, 0); }

	int clonebp_set_timing(CLONEBP_TIMING_CONFIG *io) { return io ? xfer(OP_CLONEBP_TIMING, (uintptr_t)io) : -1; }

	int ace_set(uint32_t tgid) { ACE_SET_REQUEST r; memset(&r,0,sizeof(r)); r.tgid=tgid; r.features=0xFFFFFFFFu; r.verbose=2; r.inte=2; return xfer(OP_ACE_SET,(uintptr_t)&r); }
	int ace_verbose(int on) { ACE_SET_REQUEST r; memset(&r,0,sizeof(r)); r.tgid=0; r.features=0xFFFFFFFFu; r.verbose=on; r.inte=2; return xfer(OP_ACE_SET,(uintptr_t)&r); }
	int ace_inte(int mode) { ACE_SET_REQUEST r; memset(&r,0,sizeof(r)); r.tgid=0; r.features=0xFFFFFFFFu; r.verbose=2; r.inte=mode; return xfer(OP_ACE_SET,(uintptr_t)&r); }
	int ace_set_features(uint32_t mask) { ACE_SET_REQUEST r; memset(&r,0,sizeof(r)); r.tgid=0; r.features=mask; r.verbose=2; r.inte=2; return xfer(OP_ACE_SET,(uintptr_t)&r); }

	int ace_get_stat(ACE_STAT *out) { if(!out) return -1; ACE_QUERY_REQUEST r; memset(&r,0,sizeof(r)); r.cmd=ACE_QUERY_STAT; long ret=xfer(OP_ACE_QUERY,(uintptr_t)&r); if(ret==0) *out=r.stat; return (int)ret; }
	int ace_get_features(uint32_t *out) { if(!out) return -1; ACE_QUERY_REQUEST r; memset(&r,0,sizeof(r)); r.cmd=ACE_QUERY_FEATURES; long ret=xfer(OP_ACE_QUERY,(uintptr_t)&r); if(ret==0) *out=r.features; return (int)ret; }
	int ace_get_pkgname(uint32_t pid, char *out, uint32_t cap) { if(!out||!cap) return -1; ACE_QUERY_REQUEST r; memset(&r,0,sizeof(r)); r.cmd=ACE_QUERY_PKGNAME; r.pid=pid; long ret=xfer(OP_ACE_QUERY,(uintptr_t)&r); if(ret==0) { snprintf(out,cap,"%s",r.pkgname); } return (int)ret; }

	int page_hook(uintptr_t address, const void *patch, uint32_t size)
	{
		PAGE_HOOK_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.pid = 0;
		r.action = PAGE_HOOK_INSTALL;
		r.address = (uint64_t)address;
		r.patch_buffer = (uint64_t)(uintptr_t)patch;
		r.patch_size = size;
		r.flags = 0;
		return (int)xfer(OP_PAGE_HOOK, (uintptr_t)&r);
	}

	int page_unhook(uintptr_t address)
	{
		PAGE_HOOK_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.action = PAGE_HOOK_REMOVE;
		r.address = (uint64_t)address;
		return (int)xfer(OP_PAGE_HOOK, (uintptr_t)&r);
	}

	int page_set_view_data(uintptr_t address)
	{
		HOOK_VIEW_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.view = PAGE_HOOK_VIEW_DATA;
		r.address = (uint64_t)address;
		return (int)xfer(OP_HOOK_VIEW, (uintptr_t)&r);
	}

	int page_hook_stat(PAGEHOOK_STAT *out)
	{
		if (!out) return -1;
		return (int)xfer(OP_PAGEHOOK_STAT, (uintptr_t)out);
	}

	int module_hide()
	{
		return (int)xfer(OP_MODULE_HIDE, (uintptr_t)0);
	}

	int module_show()
	{
		return (int)xfer(OP_MODULE_SHOW, (uintptr_t)0);
	}

	int module_state()
	{
		return (int)xfer(OP_MODULE_STATE, (uintptr_t)0);
	}

	/* 新驱动能力探测：返回 QM_CHAN_INFO_MAGIC，旧驱动返回负错误码/-ENOTTY */
	long channel_info()
	{
		return xfer(OP_CHAN_INFO, (uintptr_t)0);
	}

	/*
	 * 运行期绑定隐藏开关（bit0=进程隐藏，bit1=GPU 隐藏）。
	 * 通过 ioctl 通道设置，不依赖 /sys/module/QM（模块隐藏后 sysfs 不存在）。
	 */
	int set_bind_hide_mask(unsigned int mask)
	{
		if (mask > 3u)
			return -1;
		return (int)xfer(OP_HIDE_MASK, (uintptr_t)mask);
	}

	int diag_text(char *buf, size_t len)
	{
		int n;

		if (!buf || len == 0) return -1;
		if (len > QM_DIAG_MAX) len = QM_DIAG_MAX;
		buf[0] = 0;
		n = (int)xfer(OP_DIAG, (uintptr_t)buf);
		if (n < 0) buf[0] = 0;
		return n;
	}

	int paras_state(PARAS_STATE *out)
	{
		if (!out) return -1;
		memset(out, 0, sizeof(*out));
		return (int)xfer(OP_PARAS_STATE, (uintptr_t)out);
	}

	int paras_mode()
	{
		PARAS_STATE st;

		if (paras_state(&st) != 0)
			return QM_PARAS_OFF;
		if (st.hooks <= 0)
			return QM_PARAS_OFF;
		if (st.host == 4 || st.host == 5)
			return QM_PARAS_URING;
		return QM_PARAS_OFF;
	}

	uintptr_t share_alloc(size_t size, uint32_t prot,
			      uintptr_t *target_out = nullptr,
			      size_t *allocated_out = nullptr)
	{
		SHAREMEM_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.size = (uint64_t)size;
		r.protection = prot;
		if (xfer(OP_MEM_ALLOC, (uintptr_t)&r) != 0)
			return 0;
		if (target_out)    *target_out = (uintptr_t)r.target_address;
		if (allocated_out) *allocated_out = (size_t)r.allocated_size;
		return (uintptr_t)r.caller_address;
	}

	int share_free(uintptr_t target_address)
	{
		SHAREMEM_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.target_address = (uint64_t)target_address;
		return (int)xfer(OP_MEM_FREE, (uintptr_t)&r);
	}

	int ace_enable_feature(uint32_t bit, bool on)
	{
		uint32_t cur = 0;
		if (ace_get_features(&cur) < 0) return -1;
		cur = on ? (cur | bit) : (cur & ~bit);
		return ace_set_features(cur);
	}

private:
	int fd;
	int nl_fd;
	int nl_unit;
	uint32_t nl_seq;
	uint32_t paras_seq = 0;
	int paras_fd = -1;
	struct sockaddr_in paras_addr = {};
	pid_t pid;
	bool bound;
	pthread_mutex_t mtx;

	long xfer_impl(unsigned int op, uintptr_t arg)
	{
		long ret;

		pthread_mutex_lock(&mtx);
		ret = xfer_locked(op, arg);
		/*
		 * 目标进程被 -9 / 崩溃后，内核会把会话就地拆掉并返回 ESRCH，
		 * 未绑定时返回 ENOTCONN。旧客户端把 bound 当缓存，于是之后每次
		 * 调用都撞同一个错误、永不重绑（表现为“驱动连不上了”）。
		 * 这里遇到这两个错误码就自动重绑一次再重试。
		 */
		if (ret < 0 && (errno == ESRCH || errno == ENOTCONN) &&
		    op != OP_BIND && op != OP_UNBIND && pid > 0) {
			if (xfer_locked(OP_BIND, (uintptr_t)pid) == 0)
				ret = xfer_locked(op, arg);
		}
		pthread_mutex_unlock(&mtx);
		return ret;
	}

	uint8_t chan_key[32];
	bool    chan_key_ok = false;
	uint32_t chan_seq = 1;

	/*
	 * 通道密钥由固定握手标签派生，
	 * 与 QM.ko 的 chan_key_build() 保持一致。
	 * token 形参保留只为接口兼容，不再参与密钥计算。
	 */
	void set_channel_token(const char *token)
	{
		static const char tag[] = "QM-CHAN-V1";
		unsigned int tl = (unsigned int)sizeof(tag) - 1;

		(void)token;
		qm_hmac_detail::hmac_sha256((const uint8_t *)tag, tl,
					    (const uint8_t *)tag, tl, chan_key);
		chan_key_ok = true;
	}

	long xfer_locked(unsigned int op, uintptr_t arg)
	{
		if (fd >= 0)
			return ioctl(fd, op, (unsigned long)arg);


		struct QM_rt_hdr h;

		memset(&h, 0, sizeof(h));
		h.pid = (uint32_t)getpid();
		h.a = (uint64_t)arg;
		return ioctl((int)(QM_RT_FD_BASE + (op & 0xFFu)),
			     (unsigned long)(uintptr_t)&h, 0UL);
	}
public:

	static int paras_kernel_mode()
	{
		int fd = ::open("/sys/module/QM/parameters/diag", O_RDONLY);
		char buf[512];
		ssize_t n;
		char host[16] = {0};
		int hooks = 0;

		if (fd < 0)
			return QM_PARAS_OFF;
		n = ::read(fd, buf, sizeof(buf) - 1);
		::close(fd);
		if (n <= 0)
			return QM_PARAS_OFF;
		buf[n] = 0;

		{
			const char *p = strstr(buf, "paras: host=");

			if (!p)
				return QM_PARAS_OFF;
			p += strlen("paras: host=");
			if (sscanf(p, "%15[^(](%*d) hooks=%d", host, &hooks) < 2)
				return QM_PARAS_OFF;
		}

		if (hooks <= 0)
			return QM_PARAS_OFF;

		if (!strncmp(host, "uring", 5) || !strncmp(host, "all", 3))
			return QM_PARAS_URING;
		return QM_PARAS_OFF;
	}



	long xfer_paras_uring(unsigned int op, uintptr_t arg)
	{
		QM_PARAS_HDR h;
		long ret;

		QM_paras_fill(h, ++paras_seq, op, (uint64_t)arg);

		ret = syscall(__NR_io_uring_enter, 0, 0UL, 0UL,
		              1UL << 3, &h, (size_t)sizeof(h));
		if (ret == (long)sizeof(h))
			return (long)h.arg;

		return (long)h.arg;
	}

	long xfer_paras(unsigned int op, uintptr_t arg)
	{

		int m = paras_mode();

		if (m == QM_PARAS_URING)
			return xfer_paras_uring(op, arg);
		return xfer_impl(op, arg);
	}

public:
	template <typename T>
	long xfer(unsigned int op, T arg)
	{
		return xfer_impl(op, (uintptr_t)arg);
	}

	explicit c_QM(int unit = 0)
	{
		(void)unit;
		fd = -1;
		nl_fd = -1;
		nl_unit = -1;
		bound = false;
		nl_seq = 0;
		pid = 0;
		pthread_mutex_init(&mtx, NULL);
		frame_.attach(this);
		snap_.attach(this);

		if (!try_hook())
			printf("[ - ] prctl hook 探测失败, 请确认驱动已加载\n");
	}

	bool try_hook()
	{
		long r = ioctl((int)QM_RT_FD_PROBE, 0UL, 0UL);

		if (r != (long)QM_CHAN_PROBE_OK)
			return false;
		nl_fd = 0;
		nl_unit = 0;
		return true;
	}

	explicit c_QM(const char *dev)
	{
		fd = -1;
		nl_fd = -1;
		nl_unit = -1;
		bound = false;
		nl_seq = 0;
		pid = 0;
		pthread_mutex_init(&mtx, NULL);
		frame_.attach(this);
		snap_.attach(this);

		fd = open(dev, O_RDWR);
		if (fd < 0)
			printf("[ - ] open %s 失败: %s\n", dev, strerror(errno));
	}

	~c_QM()
	{
		snap_.stop();
		if (bound)
			xfer_locked(OP_UNBIND, 0);
		if (fd >= 0)
			close(fd);
		pthread_mutex_destroy(&mtx);
	}

	bool ok() const { return fd > 0 || nl_fd >= 0; }
	bool is_bound() const { return bound; }
	pid_t target_pid() const { return pid; }
	int hook_state() const { return nl_fd >= 0 ? 1 : 0; }

	bool initialize(pid_t target)
	{
		if (xfer_impl(OP_BIND, (uintptr_t)target) != 0)
		{
			printf("[ - ] bind pid %d 失败\n", target);
			return false;
		}
		pid = target;
		bound = true;
		return true;
	}

	int unbind()
	{
		int ret = (int)xfer_impl(OP_UNBIND, 0);

		bound = false;
		pid = 0;
		return ret;
	}

	int set_mode(int mode)
	{
		MODE_REQUEST mr;

		mr.mode = (uint32_t)mode;
		return (int)xfer_impl(OP_SET_MODE, (uintptr_t)&mr);
	}

	int set_fast() { return set_mode(MODE_FAST); }
	int set_safe() { return set_mode(MODE_SAFE); }

	bool read(uintptr_t addr, void *buffer, size_t size)
	{
		COPY_MEMORY cm;

		cm.pid = pid;
		cm.addr = addr;
		cm.buffer = buffer;
		cm.size = size;
		return xfer_impl(OP_READ_MEM, (uintptr_t)&cm) == 0;
	}

	bool write(uintptr_t addr, const void *buffer, size_t size)
	{
		COPY_MEMORY cm;

		cm.pid = pid;
		cm.addr = addr;
		cm.buffer = (void *)buffer;
		cm.size = size;
		return xfer_impl(OP_WRITE_MEM, (uintptr_t)&cm) == 0;
	}

	template <typename T>
	T read(uintptr_t addr)
	{
		T res;

		memset(&res, 0, sizeof(T));
		read(addr, &res, sizeof(T));
		return res;
	}

	template <typename T>
	bool write(uintptr_t addr, T value)
	{
		return write(addr, &value, sizeof(T));
	}

	int read_batch(const uintptr_t *addrs, void **buffers, const size_t *sizes, uint32_t count)
	{
		BATCH_REQUEST *req;
		size_t total;
		int ret;

		if (count == 0 || count > 1024 || !addrs || !buffers || !sizes)
			return -1;
		total = sizeof(BATCH_REQUEST) + (size_t)count * sizeof(BATCH_ITEM);
		req = (BATCH_REQUEST *)malloc(total);
		if (!req)
			return -1;
		req->count = count;
		req->reserved = 0;
		for (uint32_t i = 0; i < count; i++)
		{
			req->items[i].addr = addrs[i];
			req->items[i].size = sizes[i];
			req->items[i].buffer = buffers[i];
		}
		ret = (int)xfer_impl(OP_READ_BATCH, (uintptr_t)req);
		free(req);
		return ret;
	}

	int write_batch(const uintptr_t *addrs, void **buffers, const size_t *sizes, uint32_t count)
	{
		BATCH_REQUEST *req;
		size_t total;
		int ret;

		if (count == 0 || count > 1024 || !addrs || !buffers || !sizes)
			return -1;
		total = sizeof(BATCH_REQUEST) + (size_t)count * sizeof(BATCH_ITEM);
		req = (BATCH_REQUEST *)malloc(total);
		if (!req)
			return -1;
		req->count = count;
		req->reserved = 0;
		for (uint32_t i = 0; i < count; i++)
		{
			req->items[i].addr = addrs[i];
			req->items[i].size = sizes[i];
			req->items[i].buffer = buffers[i];
		}
		ret = (int)xfer_impl(OP_WRITE_BATCH, (uintptr_t)req);
		free(req);
		return ret;
	}

	template <typename C>
	int read_batch(const C &items)
	{
		uint32_t n = (uint32_t)items.size();
		uintptr_t *a;
		void **b;
		size_t *s;
		int ret;

		if (n == 0 || n > 1024)
			return -1;
		a = (uintptr_t *)malloc(sizeof(uintptr_t) * n);
		b = (void **)malloc(sizeof(void *) * n);
		s = (size_t *)malloc(sizeof(size_t) * n);
		if (!a || !b || !s) {
			free(a); free(b); free(s);
			return -1;
		}
		for (uint32_t i = 0; i < n; ++i) {
			a[i] = items[i].addr;
			b[i] = items[i].buffer;
			s[i] = items[i].size;
		}
		ret = read_batch(a, b, s, n);
		free(a); free(b); free(s);
		return ret;
	}

	template <typename C>
	int write_batch(const C &items)
	{
		uint32_t n = (uint32_t)items.size();
		uintptr_t *a;
		void **b;
		size_t *s;
		int ret;

		if (n == 0 || n > 1024)
			return -1;
		a = (uintptr_t *)malloc(sizeof(uintptr_t) * n);
		b = (void **)malloc(sizeof(void *) * n);
		s = (size_t *)malloc(sizeof(size_t) * n);
		if (!a || !b || !s) {
			free(a); free(b); free(s);
			return -1;
		}
		for (uint32_t i = 0; i < n; ++i) {
			a[i] = items[i].addr;
			b[i] = items[i].buffer;
			s[i] = items[i].size;
		}
		ret = write_batch(a, b, s, n);
		free(a); free(b); free(s);
		return ret;
	}

	struct FieldRef
	{
		size_t off;
		size_t size;
		void *dst;
	};

	int read_fields(uintptr_t base, const FieldRef *fields, int count)
	{
		BATCH_REQUEST *req;
		size_t total;
		int ret;

		if (!fields || count <= 0)
			return -1;
		if (count > 256)
			count = 256;
		total = sizeof(BATCH_REQUEST) + (size_t)count * sizeof(BATCH_ITEM);
		req = (BATCH_REQUEST *)malloc(total);
		if (!req)
			return -1;
		req->count = (uint32_t)count;
		req->reserved = 0;
		for (int i = 0; i < count; i++)
		{
			req->items[i].addr = base + fields[i].off;
			req->items[i].size = fields[i].size;
			req->items[i].buffer = fields[i].dst;
		}
		ret = (int)xfer_impl(OP_READ_BATCH, (uintptr_t)req);
		free(req);
		return ret;
	}

	uintptr_t get_module_base(const char *name)
	{
		MODULE_BASE mb;
		char buf[0x100] = {0};

		if (!name)
			return 0;
		strncpy(buf, name, sizeof(buf) - 1);
		mb.pid = pid;
		mb.name = buf;
		mb.base = 0;
		if (xfer_impl(OP_MODULE_BASE, (uintptr_t)&mb) != 0)
			return 0;
		return mb.base;
	}

	uintptr_t base_plus(const char *name, uintptr_t off)
	{
		uintptr_t b = get_module_base(name);

		return b ? b + off : 0;
	}

	void *map(uintptr_t target_va, size_t length)
	{
		if (fd < 0)
			return MAP_FAILED;
		return mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		            (off_t)(target_va & ~(uintptr_t)(getpagesize() - 1)));
	}

	static void unmap(void *p, size_t length)
	{
		if (p && p != MAP_FAILED)
			munmap(p, length);
	}

	void *map_target(uintptr_t va, size_t length)
	{
		uintptr_t page = va & ~(uintptr_t)(getpagesize() - 1);
		size_t span = length + (size_t)(va - page);
		void *p;

		if (fd < 0)
			return NULL;
		p = mmap(NULL, span, PROT_READ, MAP_SHARED, fd, (off_t)page);
		if (p == MAP_FAILED)
			return NULL;
		return (char *)p + (va - page);
	}

	void unmap_target(void *p, uintptr_t va, size_t length)
	{
		uintptr_t page = va & ~(uintptr_t)(getpagesize() - 1);
		size_t span = length + (size_t)(va - page);

		if (p)
			munmap((char *)p - (va - page), span);
	}

	int hide_file(const char *path) { return (int)xfer_impl(OP_HIDE_FILE, (uintptr_t)path); }
	int hide_process(pid_t target) { return (int)xfer_impl(OP_HIDE_PROCESS, (uintptr_t)target); }
	int unhide_all() { return (int)xfer_impl(OP_UNHIDE_ALL, 0); }

	int kgsl_hide(pid_t target) { return (int)xfer_impl(OP_KGSL_HIDE, (uintptr_t)target); }
	int kgsl_hook() { return (int)xfer_impl(OP_KGSL_HOOK, 0); }

	long call(unsigned op, uintptr_t arg) { return xfer_impl(op, arg); }

	int touch(int32_t slot, int32_t x, int32_t y, int down)
	{
		touch_event_req r;
		memset(&r, 0, sizeof(r));
		r.slot = slot; r.x = x; r.y = y; r.down = down ? 1 : 0;
		return (int)xfer_impl(OP_TOUCH, (uintptr_t)&r);
	}

	int touch_down(int x, int y, int slot = 0) { return touch(slot, x, y, 1); }
	int touch_move(int x, int y, int slot = 0) { return touch(slot, x, y, 1); }
	int touch_up(int x, int y, int slot = 0) { return touch(slot, x, y, 0); }

	/* ---- 双页表断点 ---- */
	struct pt_request {
		int32_t  tgid;
		uint32_t kind;	/* 1=读(暂不支持) 2=写(暂不支持) 4=执行 */
		uint64_t va;
		uint64_t len;
	};
	struct pt_stat {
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
	};
	struct pt_track_request {
		int32_t  tgid;
		uint32_t active;
		uint64_t va;
		uint32_t freg_mask;
		/* 非0时只在 LR == va + lr_delta 的调用里写入追踪值；0=旧行为。 */
		uint32_t lr_delta;
		uint64_t freg_val64[3];
		/* 命中后继续模拟的调用者指令数，用于把目标值写入调用者栈。 */
		uint32_t post_insns;
		uint32_t pad2;
	};

	int pt_add(int32_t tgid, uint64_t va, uint64_t len, uint32_t kind)
	{
		struct pt_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid; r.va = va; r.len = len; r.kind = kind;
		return (int)xfer_impl(OP_PT_ADD, (uintptr_t)&r);
	}
	int pt_del(int32_t tgid, uint64_t va)
	{
		struct pt_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid; r.va = va;
		return (int)xfer_impl(OP_PT_DEL, (uintptr_t)&r);
	}
	int pt_clear(void) { return (int)xfer_impl(OP_PT_CLEAR, 0); }
	int pt_query(struct pt_stat *out, int max = 8)
	{
		(void)max;
		return (int)xfer_impl(OP_PT_QUERY, (uintptr_t)out);
	}
	int pt_track_set_mask(int32_t tgid, uint64_t va, uint32_t active,
			      uint32_t freg_mask, float x, float y, float z,
			      uint32_t lr_delta = 0, uint32_t post_insns = 0)
	{
		struct pt_track_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid;
		r.active = active;
		r.va = va;
		r.freg_mask = freg_mask;
		r.lr_delta = lr_delta;
		r.post_insns = post_insns;
		memcpy(&r.freg_val64[0], &x, sizeof(x));
		memcpy(&r.freg_val64[1], &y, sizeof(y));
		memcpy(&r.freg_val64[2], &z, sizeof(z));
		return (int)xfer_impl(OP_PT_TRACK_SET, (uintptr_t)&r);
	}
	int pt_track_set(int32_t tgid, uint64_t va, uint32_t active,
			 float x, float y, float z)
	{
		return pt_track_set_mask(tgid, va, active, 0x7u, x, y, z);
	}

	/* ---- ETMDBG ---- */
	struct etm_request {
		int32_t  cpu;
		uint32_t pad;
		uint64_t start;
		uint64_t stop;
		uint64_t buf;
		uint64_t cap;
	};
	struct etm_stat {
		int32_t  active;
		int32_t  cpu;
		uint64_t start;
		uint64_t stop;
		uint64_t trace_size;
		uint64_t last_write;
		uint64_t last_pc;
		int32_t  status;
		int32_t  pad;
	};

	int etm_start(int cpu, uint64_t start, uint64_t stop)
	{
		struct etm_request r;
		memset(&r, 0, sizeof(r));
		r.cpu = cpu; r.start = start; r.stop = stop;
		return (int)xfer_impl(OP_ETM_START, (uintptr_t)&r);
	}
	int etm_stop(void) { return (int)xfer_impl(OP_ETM_STOP, 0); }
	int etm_read(void *buf, uint64_t cap)
	{
		struct etm_request r;
		memset(&r, 0, sizeof(r));
		r.buf = (uint64_t)(uintptr_t)buf; r.cap = cap;
		return (int)xfer_impl(OP_ETM_READ, (uintptr_t)&r);
	}
	int etm_stat(struct etm_stat *out)
	{
		return (int)xfer_impl(OP_ETM_STAT, (uintptr_t)out);
	}

	/* ---- 影子页迁移 ---- */
	struct ghost_request {
		int32_t  tgid;
		uint32_t pad;
		uint64_t size;
		uint64_t near;
		uint64_t base;
		uint64_t buf;
	};
	struct ghost_info {
		int32_t  active;
		int32_t  tgid;
		uint64_t base;
		uint64_t size;
		uint64_t written;
		int32_t  status;
		int32_t  pad;
	};

	int ghost_reserve(int32_t tgid, uint64_t size, uint64_t near = 0,
	                  uint64_t *base_out = nullptr)
	{
		struct ghost_request r;
		int ret;

		memset(&r, 0, sizeof(r));
		r.tgid = tgid; r.size = size; r.near = near;
		ret = (int)xfer_impl(OP_GHOST_RESERVE, (uintptr_t)&r);
		/* OP 返回值是 (int)base，可能被截断；完整地址通过 base_out 带回。 */
		if (base_out)
			*base_out = r.base;
		return ret;
	}
	int ghost_write(uint64_t base, const void *data, uint64_t size)
	{
		struct ghost_request r;
		memset(&r, 0, sizeof(r));
		r.base = base; r.buf = (uint64_t)(uintptr_t)data; r.size = size;
		return (int)xfer_impl(OP_GHOST_WRITE, (uintptr_t)&r);
	}
	int ghost_info(int32_t tgid, struct ghost_info *out)
	{
		struct ghost_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid; r.buf = (uint64_t)(uintptr_t)out;
		return (int)xfer_impl(OP_GHOST_INFO, (uintptr_t)&r);
	}
	int ghost_destroy(int32_t tgid)
	{
		struct ghost_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid;
		return (int)xfer_impl(OP_GHOST_DESTROY, (uintptr_t)&r);
	}

	/* ---- 虚拟触控 ---- */
	struct vinput_request {
		int32_t slots, slot, x, y, touching, pad;
	};

	int vinput_init(int slots = 10)
	{
		struct vinput_request r;
		memset(&r, 0, sizeof(r));
		r.slots = slots;
		return (int)xfer_impl(OP_VINPUT_INIT, (uintptr_t)&r);
	}
	int vinput_event(int slot, int x, int y, int touching)
	{
		struct vinput_request r;
		memset(&r, 0, sizeof(r));
		r.slot = slot; r.x = x; r.y = y; r.touching = touching;
		return (int)xfer_impl(OP_VINPUT_EVENT, (uintptr_t)&r);
	}
	int vinput_active(void) { return (int)xfer_impl(OP_VINPUT_ACTIVE, 0); }

	int ipibp_set(uint32_t slot, uint64_t addr, uint32_t ctl = IPIBP_BCR_PMC)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_SET; r.slot = slot; r.addr = addr; r.ctl = ctl;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	/*
	 * per-TID 硬件断点/观察点：rsv=tid，ctl 高字节=type/len。
	 * X 用 HW_BREAKPOINT_X；R/W/RW 是数据读/写/读写观察点。
	 */
	int ipibp_set_tid(uint32_t slot, uint32_t tid, uint64_t addr,
			  uint32_t type = IPIBP_TYPE_X,
			  uint32_t len = IPIBP_LEN_DEFAULT)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_SET; r.slot = slot; r.addr = addr;
		r.rsv = tid;
		r.ctl = ((type & 0xFu) << IPIBP_TYPE_SHIFT) |
			((len & 0xFu) << IPIBP_LEN_SHIFT);
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_enable_tid(uint32_t slot, uint32_t tid)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_ENABLE; r.slot = slot; r.rsv = tid;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_disable_tid(uint32_t slot, uint32_t tid)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_DISABLE; r.slot = slot; r.rsv = tid;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_clear_tid(uint32_t tid)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_CLEAR; r.rsv = tid;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_enable(uint32_t slot)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_ENABLE; r.slot = slot;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_disable(uint32_t slot)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_DISABLE; r.slot = slot;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_clear()
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_CLEAR;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int ipibp_query(struct ipibp_stat *out)
	{
		union {
			struct ipibp_req req;
			struct ipibp_stat st;
		} u;
		int ret;
		if (!out)
			return -1;
		memset(&u, 0, sizeof(u));
		u.req.action = IPIBP_ACT_QUERY;
		ret = (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&u);
		if (ret == 0)
			*out = u.st;
		return ret;
	}

	int ipibp_query_tid(uint32_t tid, struct ipibp_stat *out)
	{
		union {
			struct ipibp_req req;
			struct ipibp_stat st;
		} u;
		int ret;
		if (!out)
			return -1;
		memset(&u, 0, sizeof(u));
		u.req.action = IPIBP_ACT_QUERY;
		u.req.rsv = tid;
		ret = (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&u);
		if (ret == 0)
			*out = u.st;
		return ret;
	}

	int ipibp_track_set(uint32_t slot, uint32_t tid, bool active,
			    const float *vals)
	{
		struct ipibp_req r;
		if (!vals)
			return -1;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_TRACK;
		r.slot = slot;
		r.rsv = tid;
		r.ctl = active ? 1u : 0u;
		r.addr = (uint64_t)(uintptr_t)vals;
		return (int)xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	long ipibp_track_info()
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_TRACK_INFO;
		return xfer_impl(QM_OP_IPIBP, (uintptr_t)&r);
	}

	int touch_status(struct touch_status *out)
	{
		return out ? (int)xfer_impl(OP_TOUCH_STATUS, (uintptr_t)out) : -1;
	}


	int ksgyro_setup(uint32_t convert_offset, uint32_t sensor_api,
	                 int32_t *result_out = nullptr)
	{
		ks_gyro_setup_req r;
		int ret;

		memset(&r, 0, sizeof(r));
		r.version = KS_GYRO_ABI_VERSION;
		r.convert_offset = convert_offset;
		r.sensor_api = sensor_api;
		ret = (int)xfer_impl(OP_KSGYRO_SETUP, (uintptr_t)&r);
		if (result_out)
			*result_out = (int32_t)r.result;
		return ret;
	}

	int ksgyro_motion(float x, float y, bool enabled,
	                  int32_t *result_out = nullptr)
	{
		ks_gyro_motion_req r;
		union { float f; uint32_t u; } cx, cy;
		int ret;

		memset(&r, 0, sizeof(r));
		cx.f = x; cy.f = y;
		r.x = cx.u; r.y = cy.u; r.enabled = enabled ? 1 : 0;
		ret = (int)xfer_impl(OP_KSGYRO_MOTION, (uintptr_t)&r);
		if (result_out)
			*result_out = (int32_t)r.result;
		return ret;
	}

	int ksgyro_get(ks_gyro_state *out)
	{
		return out ? (int)xfer_impl(OP_KSGYRO_GET, (uintptr_t)out) : -1;
	}

	int ksgyro_disable() { return (int)xfer_impl(OP_KSGYRO_DISABLE, 0); }

	int udp_init(int32_t pid, uint32_t min_payload, uint32_t max_payload)
	{
		udp_cap_init_req r;
		memset(&r, 0, sizeof(r));
		r.pid = pid; r.min_payload = min_payload; r.max_payload = max_payload;
		return (int)xfer_impl(OP_UDP_INIT, (uintptr_t)&r);
	}

	int udp_read(udp_cap_packet *pkts, uint32_t max_count,
		     uint32_t *out_count, uint64_t *captured, uint64_t *overflow)
	{
		udp_cap_read_req r;
		memset(&r, 0, sizeof(r));
		r.max_count = max_count;
		r.buf = (uint64_t)(uintptr_t)pkts;
		if (xfer_impl(OP_UDP_READ, (uintptr_t)&r) != 0)
			return -1;
		if (out_count) *out_count = r.out_count;
		if (captured)  *captured  = r.captured;
		if (overflow)  *overflow  = r.overflow;
		return 0;
	}

	int udp_stop() { return (int)xfer_impl(OP_UDP_STOP, 0); }

	int uxn(int32_t pid, uint32_t action, uintptr_t addr,
		uint64_t *orig_pte, uint32_t *state)
	{
		uxn_request r;
		memset(&r, 0, sizeof(r));
		r.pid = pid; r.action = action; r.addr = (uint64_t)addr;
		if (xfer_impl(OP_UXN, (uintptr_t)&r) != 0)
			return -1;
		if (orig_pte) *orig_pte = r.orig_pte;
		if (state)    *state    = r.state;
		return 0;
	}

	int uxn_arm(int32_t pid, uintptr_t addr, uint64_t *orig_pte)
	{
		return uxn(pid, UXN_ACTION_ARM, addr, orig_pte, NULL);
	}

	int uxn_disarm(int32_t pid, uintptr_t addr)
	{
		return uxn(pid, UXN_ACTION_DISARM, addr, NULL, NULL);
	}

	int clonebp_del(uint32_t pid, uint32_t slot)
	{
		CLONEBP_SLOT_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.pid = pid; r.slot = slot;
		return (int)xfer_impl(OP_CLONEBP_DEL, (uintptr_t)&r);
	}

	int clonebp_rearm(uint32_t pid, uint32_t slot)
	{
		CLONEBP_SLOT_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.pid = pid; r.slot = slot;
		return (int)xfer_impl(OP_CLONEBP_REARM, (uintptr_t)&r);
	}

	int mem_alloc(SHAREMEM_REQUEST *req)
	{
		return req ? (int)xfer_impl(OP_MEM_ALLOC, (uintptr_t)req) : -1;
	}

	int mem_free(SHAREMEM_REQUEST *req)
	{
		return req ? (int)xfer_impl(OP_MEM_FREE, (uintptr_t)req) : -1;
	}

	class Frame
	{
	public:
		Frame() : owner_(NULL), gen_(1)
		{
			memset(tab_, 0, sizeof(tab_));
		}

		explicit Frame(c_QM *owner) : owner_(owner), gen_(1)
		{
			memset(tab_, 0, sizeof(tab_));
		}

		void attach(c_QM *owner) { owner_ = owner; }

		void begin()
		{
			if (++gen_ == 0)
			{
				gen_ = 1;
				memset(tab_, 0, sizeof(tab_));
			}
		}

		bool read(uintptr_t addr, uint64_t &out)
		{
			Slot &s = tab_[(addr >> 3) & (kSlots - 1)];

			if (s.gen == gen_ && s.addr == addr)
			{
				out = s.val;
				++hits_;
				return true;
			}
			if (!owner_ || !owner_->read(addr, &out, sizeof(out)))
				return false;
			s.addr = addr;
			s.val = out;
			s.gen = gen_;
			return true;
		}

		int hit_stats() const { return hits_; }
		void reset_stats() { hits_ = 0; }

	private:
		enum { kSlots = 2048 };
		struct Slot
		{
			uintptr_t addr;
			uint64_t val;
			uint32_t gen;
			uint32_t pad;
		};

		c_QM *owner_;
		Slot tab_[kSlots];
		uint32_t gen_;
		int hits_;
	};

	template <typename T>
	class Snapshot
	{
	public:
		Snapshot() : owner_(NULL), v_(0), ok_(false), addr_(0), hz_(60), run_(false) {}
		explicit Snapshot(c_QM *owner) : owner_(owner), v_(0), ok_(false), addr_(0), hz_(60), run_(false) {}
		~Snapshot() { stop(); }

		void attach(c_QM *owner) { owner_ = owner; }

		void start(uintptr_t addr, int hz = 60)
		{
			stop();
			addr_ = addr;
			hz_ = (hz < 1) ? 1 : (hz > 240 ? 240 : hz);
			run_.store(true);
			th_ = std::thread(&Snapshot::loop, this);
		}

		void start(c_QM *owner, uintptr_t addr, int hz = 60)
		{
			attach(owner);
			start(addr, hz);
		}

		void stop()
		{
			run_.store(false);
			if (th_.joinable())
				th_.join();
		}

		T value() const { return (T)v_.load(std::memory_order_relaxed); }
		bool fresh() const { return ok_.load(std::memory_order_relaxed); }

	private:
		void loop()
		{
			const long period_us = 1000000L / hz_;

			while (run_.load(std::memory_order_relaxed))
			{
				uint64_t tmp = 0;

				if (owner_ && owner_->read(addr_, &tmp, sizeof(tmp)))
				{
					v_.store(tmp, std::memory_order_relaxed);
					ok_.store(true, std::memory_order_relaxed);
				}
				usleep((useconds_t)period_us);
			}
		}

		c_QM *owner_;
		std::atomic<uint64_t> v_;
		std::atomic<bool> ok_;
		uintptr_t addr_;
		int hz_;
		std::thread th_;
		std::atomic<bool> run_;
	};

	static c_QM &instance(pid_t target = 0, int unit = 0)
	{
		static c_QM inst(unit);

		if (target > 0 && !inst.is_bound())
			inst.initialize(target);
		return inst;
	}

	void frame_begin() { frame_.begin(); }
	bool frame_read(uintptr_t addr, uint64_t &out) { return frame_.read(addr, out); }
	template <typename T>
	bool frame_read(uintptr_t addr, T &out)
	{
		uint64_t v = 0;

		if (!frame_.read(addr, v))
			return false;
		out = (T)v;
		return true;
	}
	int frame_hits() const { return frame_.hit_stats(); }
	void frame_reset_stats() { frame_.reset_stats(); }

	bool snap_start(uintptr_t addr, int hz = 60) { snap_.start(addr, hz); return true; }
	void snap_stop() { snap_.stop(); }
	uint64_t snap_u64() const { return (uint64_t)snap_.value(); }
	template <typename T>
	T snap_value() const { return (T)snap_.value(); }
	bool snap_fresh() const { return snap_.fresh(); }

private:
	Frame frame_;
	Snapshot<uint64_t> snap_;

};

#ifdef QM_ENABLE_LEGACY_GLOBAL_DRIVER
static c_QM *driver = &c_QM::instance();

static_assert(sizeof(CLONEBP_SET_REQUEST) == 8, "CLONEBP_SET_REQUEST 必须 8 字节");
static_assert(sizeof(CLONEBP_POINT_CONFIG) == 312, "CLONEBP_POINT_CONFIG 必须 312 字节");
static_assert(sizeof(CLONEBP_RECORD) == 288, "CLONEBP_RECORD 必须 288 字节");
static_assert(sizeof(CLONEBP_SET_RECORD_REQUEST) == 320, "CLONEBP_SET_RECORD_REQUEST 必须 320 字节");
static_assert(sizeof(CLONEBP_RECORDS_REQUEST) == 32, "CLONEBP_RECORDS_REQUEST 必须 32 字节");
static_assert(sizeof(CLONEBP_CONFIG) == 64, "CLONEBP_CONFIG 必须 64 字节");
static_assert(sizeof(CLONEBP_TIMING_CONFIG) == 48, "CLONEBP_TIMING_CONFIG 必须 48 字节");
static_assert(sizeof(CLONEBP_SLOT_REQUEST) == 8, "CLONEBP_SLOT_REQUEST 必须 8 字节");

#endif

#endif
