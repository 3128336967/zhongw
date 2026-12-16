/*
 * auth_decrypt.cpp —— 把 auth_payload.h 的 C++ 解密逻辑包成 C 接口。
 *
 * auth_payload.h 用了 <cstring>/nullptr 和 OpenSSL EVP，只能按 C++ 编；
 * 刷入器主体是 C，所以这里单独一个 C++ 翻译单元，对 main.c 只暴露
 * auth_payload_c.h 里的 auth_payload_t / auth_decrypt_payload_c()。
 */
#include <cstddef>
#include <cstring>

#include "auth_payload_c.h"
#include "auth_payload.h"

static_assert(sizeof(AuthPayload) == sizeof(auth_payload_t),
	      "AuthPayload 与 auth_payload_t 大小必须一致");
static_assert(offsetof(AuthPayload, card_key) == offsetof(auth_payload_t, card_key),
	      "card_key 偏移必须一致");
static_assert(offsetof(AuthPayload, machine_code) == offsetof(auth_payload_t, machine_code),
	      "machine_code 偏移必须一致");
static_assert(offsetof(AuthPayload, token) == offsetof(auth_payload_t, token),
	      "token 偏移必须一致");

extern "C" bool auth_decrypt_payload_c(const char *b64_input, auth_payload_t *out)
{
	AuthPayload payload = {};

	if (!b64_input || !out)
		return false;
	if (!auth_decrypt_payload(b64_input, &payload))
		return false;

	std::memcpy(out, &payload, sizeof(payload));
	return true;
}
