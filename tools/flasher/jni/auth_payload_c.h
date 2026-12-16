#ifndef AUTH_PAYLOAD_C_H
#define AUTH_PAYLOAD_C_H

/*
 * auth_decrypt_payload() 的 C 入口。
 *
 * 真正的 RSA + AES-GCM 解密在 auth_payload.h 里（C++ 实现，依赖 OpenSSL），
 * 由 auth_decrypt.cpp 包一层 C 接口，main.c 只认这个头文件。
 * 两边结构体字段顺序、大小必须一致，auth_decrypt.cpp 里有 static_assert 兜底。
 */

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct auth_payload_t {
	char card_key[128];
	char machine_code[256];
	char token[2048];
} auth_payload_t;

bool auth_decrypt_payload_c(const char *b64_input, auth_payload_t *out);

#ifdef __cplusplus
}
#endif

#endif /* AUTH_PAYLOAD_C_H */
