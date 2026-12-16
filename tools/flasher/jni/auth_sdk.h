#ifndef AUTH_SDK_H
#define AUTH_SDK_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * 初始化认证 SDK
 * 必须在调用 auth_verify_direct()之前调用
 * @param app_key       从后台获取的 APP_KEY
 * @param client_secret 从开发文档获取的 CLIENT_SECRET
 * @return true 表示成功
 */
bool auth_init(const char* app_key, const char* client_secret);

/**
 * 直接传参验证，无需 XML 文件
 * @param card_key     卡密（必填）
 * @param token        上次保存的 token，没有传 NULL 或空字符串
 * @param machine_code 上次保存的机器码，没有传 NULL 或空字符串（传入则跳过指纹采集）
 * @return true 表示验证成功
 */
bool auth_verify_direct(const char* card_key, const char* token, const char* machine_code);

#ifdef __cplusplus
}
#endif

#endif /* AUTH_SDK_H */

