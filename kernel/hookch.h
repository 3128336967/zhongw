#ifndef _QM_HOOKCH_H_
#define _QM_HOOKCH_H_

#include <linux/types.h>

#define QM_HOOK_OPT		0x5744u
#define QM_CHAN_FD		0x5745u
#define QM_RT_FD_BASE		0x5A0u
#define QM_RT_FD_LAST		(QM_RT_FD_BASE + 0xFFu)
#define QM_RT_FD_PROBE	(QM_RT_FD_BASE + 0xFFu)

struct QM_rt_hdr {
	u32 pid;
	u32 pad;
	u64 a;
	u64 b;
	u64 c;
} __packed;
#define QM_HOOK_PROBE_OP	0x574E00FFu
#define QM_HOOK_FRAME_OP	0x574E00FEu
#define QM_CHAN_VER		1u
#define QM_CHAN_FRAME_LEN	44u
#define QM_CHAN_MAC_LEN	8u
#define QM_CHAN_PROBE_OK	0x57434F4Eu

struct QM_chan_frame {
	u32 magic;
	u8  ver;
	u8  flags;
	u16 hdr_len;
	u32 op;
	u32 seq;
	u32 rsv;
	u64 arg;
	u64 ts;
	u8  mac[QM_CHAN_MAC_LEN];
} __packed;

#define QM_CHAN_MAGIC 0x31465357u

int  QM_hook_install(void);
void QM_hook_stage(const char *s);
void QM_hook_remove(void);
void QM_hook_quiesce(void);
int  QM_hook_state(void);
const char *QM_hook_engine(void);
void QM_hook_chan_key(const u8 **key, unsigned int *len);

#endif
