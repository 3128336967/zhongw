#ifndef _QM_IPIBP_H_
#define _QM_IPIBP_H_

#include <linux/types.h>

#define IPIBP_MAX_POINTS	16
#define IPIBP_IDX_BVR		0
#define IPIBP_IDX_BCR		16
#define IPIBP_IDX_WVR		32
#define IPIBP_IDX_WCR		48

#define IPIBP_ACT_SET		0
#define IPIBP_ACT_ENABLE	1
#define IPIBP_ACT_DISABLE	2
#define IPIBP_ACT_CLEAR		3
#define IPIBP_ACT_QUERY		4
/* per-TID 硬件追踪：rsv=tid，addr=用户态 float[3]，ctl=本帧是否覆盖 */
#define IPIBP_ACT_TRACK		5
/* 新驱动能力探测：ipibp_control 返回 IPIBP_TRACK_MAGIC */
#define IPIBP_ACT_TRACK_INFO	6
#define IPIBP_TRACK_MAGIC	0x49504250u

#define IPIBP_BCR_E		(1u << 0)
#define IPIBP_BCR_PMC		(0x2u << 1)
#define IPIBP_BCR_BAS_ANY	(0u << 5)
#define IPIBP_BCR_BAS_MATCH	(0x3u << 5)

/* rsv != 0 时为 per-TID 模式：rsv=tid，ctl 高字节编码类型/长度 */
#define IPIBP_TYPE_SHIFT	28
#define IPIBP_TYPE_MASK		(0xFu << IPIBP_TYPE_SHIFT)
#define IPIBP_TYPE_X		0u
#define IPIBP_TYPE_R		1u
#define IPIBP_TYPE_W		2u
#define IPIBP_TYPE_RW		3u
#define IPIBP_LEN_SHIFT		24
#define IPIBP_LEN_MASK		(0xFu << IPIBP_LEN_SHIFT)
#define IPIBP_LEN_DEFAULT	0u
#define IPIBP_LEN_1		1u
#define IPIBP_LEN_2		2u
#define IPIBP_LEN_4		3u
#define IPIBP_LEN_8		4u

struct ipibp_req {
	u32 action;
	u32 slot;
	u64 addr;
	u32 ctl;
	u32 rsv;
};

struct ipibp_stat {
	u32 cnt;
	u32 online;
	u64 hits[IPIBP_MAX_POINTS];
	u64 pc[IPIBP_MAX_POINTS];
	u32 enable[IPIBP_MAX_POINTS];
	u32 rsv;
};

int  ipibp_init(void);
void ipibp_exit(void);
long ipibp_control(void __user *uarg);
void ipibp_ptrace_clear_all(void);
void ipibp_tid_clear_all(void);

#endif
