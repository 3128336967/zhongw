#ifndef _QM_HMAC_H_
#define _QM_HMAC_H_

/*
 * 通道 MAC 使用的 HMAC-SHA256 原语。
 * 这里只提供算法。
 */

typedef unsigned int   qm_u32;
typedef unsigned char  qm_u8;

/* HMAC-SHA256，out 为 32 字节 */
void qm_hmac_sha256(const qm_u8 *key, unsigned int key_len,
		    const qm_u8 *msg, unsigned int msg_len, qm_u8 *out);

#endif
