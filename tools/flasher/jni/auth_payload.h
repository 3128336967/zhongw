#pragma once
/*
 * 使用前先生成密钥对：
 *   openssl genrsa -out private.pem 2048
 *   openssl rsa -in private.pem -pubout -out public.pem
 * 将 private.pem 内容替换到下方 RSA_PRIV_KEY_PEM。
 * public.pem 交给启动器加密用。
 */

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <cstring>
#include <cstdlib>
#include <ctime>

// -------- 替换为你自己的 RSA-2048 私钥 --------
static const char RSA_PRIV_KEY_PEM[] = R"(
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCnE+ugHuM57DKN
MdGXslVceJBmNn0FhZv7K7p7lPjAcrnNam6oMlQmEfxntMDgzx3G/VAjP+AUauOs
nFajrpRj7apndAd7uirET7BdY3NIwOKaBIxUr7YxvTv44LPBD4if5D2DQyeNtgvy
8wzuT8nYmJ1ib2uQeMTo0TP8bF495zDOt/ERfa7rLZxgpr7cFeKdQeWLJ0v6gpMD
JqlOohfgfJRCjcn95ykE6nGMFB9dRFXFar+DAfLQ3huiYlK79IgEaxgUooXSyykP
5u5SStVBaqMfTFfrtEcNyK891uydY7DS3oR0sdDsMhPnnR5KaaR0i6pzrdpb2XJV
+TnehXs9AgMBAAECggEABvauFezjpJjjHH5skWmF5EZEInZ37IB+mU/fxGHXolHF
y7l5Zjo+xp1uSzY96cDIKXCKZAW4BbHUzm9vrv/KQIX52bj8zNvcB3WY0LOh7PDZ
IPk6jhcKvXT5KGzZIR1QIPXm2G82mVHymowlyFL8AzKNMLqbHZjjAB8kDwvHO8Yz
NcyU/C6/BhCG14jTmNBZOCiK1uieXlsOrQHjUw0E/MJWIcw5SFyWWptkS+GoG7Kh
W3qgPS1Dc16H8AURej1HHM+nqmvyFJtdZG48Yj20YMJqupiaF1X8R3Nas8/GRaQE
8//1rRkpUoBQXIeDAwX5PooyzVLB8e2WT5UrEtsdEwKBgQDhIUjrj/9hY5QkRxQu
IsDvzYYF8eK9bwfkzMys7vbmKvhpVjBwUTTMwyRtqB3IOkprR1TqAbRL7CwliSsU
+94m8AAKYugRoTmIBDvKoYN/WMNC6kWKWWy+/PaEUKoqC7Ipo+aPmKk7oV4Bbrzp
QH8+nff0ZFIpZHggUk+8fx6mfwKBgQC9/NXOp23J3m15x/jlk1U5/gH6LF4R5dVm
XmlTNlorH1gg+evAnpqU8K50DKRJy4MGdUbscD7s/AiT96m43xXUrUCxjxZ885/H
9YnKwEgBACZ2jvfWPxgxASgwiMEo97qQOc0z+bYpo1XjoEwrnc8xilcKmDuRCWsj
gzgGfBwYQwKBgAfIuNa8Qd5CLSsb8gyuUvF3r7yg4nAeWK2Gj0UjdhH7Rl+OBVq8
1BCIZsgL2gvESDJxYvQ8XtmJLvWVSpINK185SScSyGdjpbOYQeD9uKg8j3PO2dyw
vtvTr0pf56JQiTZ7Xkt0wdU3/SIbjBicjEnD+IDQvy6DNMwZTHx+ALdNAoGAPX7C
QgLFsarSarHEqaK32m6Se0SzKj3nhhwXIX0dUInzv7DFk3KC/KSvAxc4cj5yabu6
OjvW0mR97k8i25kx+sYdg5uaHtXIqTOb50m3xMMksAl0xR9lGC+Ur6kERNtyws5C
0okIYo/g9C3lmdSZxSJPLDm8RiTzTepiTw8LFPsCgYAqU8s8SwJ8cplHZtfdu30m
ERMk2Eq9VXeDS2xRC5zJlTbl2Fl773OkxO7xI5pOYf2RldnBqrnhinp4uPi9OCNk
GxgDj8DbQSvmK2I84nNjnM1/uADc2ybfZlEpscbjrApIG2eLu31ex6iLPm8EENMj
4/hu3m5KDJGVMVCrQEWsoQ==
-----END PRIVATE KEY-----
)";
// ----------------------------------------------

struct AuthPayload {
    char card_key[128];
    char machine_code[256];
    // JWT tokens can exceed 512 bytes; keep enough room for the SDK token buffer.
    char token[2048];
};

// RSA 密钥长度固定：2048 位 = 256 字节
static const size_t RSA_ENCRYPTED_KEY_LEN = 256;
static const size_t GCM_IV_LEN = 12;
static const size_t GCM_TAG_LEN = 16;

/*
 * 混合解密：输入是 base64( rsa_encrypted_aes_key(256B) | iv(12B) | aes_gcm_ciphertext_with_tag )
 * 1. RSA-OAEP 私钥解出 32 字节 AES-256 密钥
 * 2. AES-256-GCM 解密剩余部分得到 "card_key|machine_code|token|timestamp"
 * 返回 true 表示解密成功且时间戳有效
 */
// EVP_DecodeBlock 解码整块 base64，避免 BIO_f_base64 的 BIO_read
// 单次调用可能只解出部分数据（内部按块处理）导致数据被静默截断的问题。
// 返回解码后的字节数，失败返回 -1。
static int auth_base64_decode(const char* in, unsigned char* out, size_t out_cap) {
    size_t in_len = strlen(in);
    if (in_len == 0 || in_len % 4 != 0) return -1;

    int pad = 0;
    if (in_len >= 1 && in[in_len - 1] == '=') pad++;
    if (in_len >= 2 && in[in_len - 2] == '=') pad++;
    size_t decoded_len = (in_len / 4) * 3 - (size_t)pad;
    if (decoded_len > out_cap) return -1;

    if (EVP_DecodeBlock(out, (const unsigned char*)in, (int)in_len) < 0) return -1;
    return (int)decoded_len;
}

static bool auth_decrypt_payload(const char* b64_input, AuthPayload* out) {
    // 1. base64 decode
    unsigned char combined[3072];
    int combined_len = auth_base64_decode(b64_input, combined, sizeof(combined));
    if (combined_len <= (int)(RSA_ENCRYPTED_KEY_LEN + GCM_IV_LEN + GCM_TAG_LEN)) {
        return false;
    }

    const unsigned char* enc_aes_key = combined;
    const unsigned char* iv = combined + RSA_ENCRYPTED_KEY_LEN;
    const unsigned char* gcm_data = combined + RSA_ENCRYPTED_KEY_LEN + GCM_IV_LEN;
    size_t gcm_data_len = (size_t)combined_len - RSA_ENCRYPTED_KEY_LEN - GCM_IV_LEN;
    if (gcm_data_len <= GCM_TAG_LEN) {
        return false;
    }
    size_t cipher_len = gcm_data_len - GCM_TAG_LEN;
    const unsigned char* tag = gcm_data + cipher_len;
   
    // 2. 加载私钥，RSA 解出 AES 密钥
    BIO* keybio = BIO_new_mem_buf(RSA_PRIV_KEY_PEM, -1);
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(keybio, nullptr, nullptr, nullptr);
    BIO_free(keybio);
    if (!pkey) {
        return false;
    }

    EVP_PKEY_CTX* rsa_ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    if (!rsa_ctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    unsigned char aes_key[32] = {};
    // Some Android/OpenSSL builds require the RSA decrypt output buffer to
    // be at least the modulus size, even when OAEP plaintext is shorter.
    unsigned char rsa_plain[RSA_ENCRYPTED_KEY_LEN] = {};
    size_t rsa_plain_len = sizeof(rsa_plain);
    ERR_clear_error();
    int rsa_init = EVP_PKEY_decrypt_init(rsa_ctx);
    int rsa_padding = rsa_init > 0
        ? EVP_PKEY_CTX_set_rsa_padding(rsa_ctx, RSA_PKCS1_OAEP_PADDING) : 0;
    int rsa_oaep_md = rsa_padding > 0
        ? EVP_PKEY_CTX_set_rsa_oaep_md(rsa_ctx, EVP_sha256()) : 0;
    int rsa_mgf1_md = rsa_oaep_md > 0
        ? EVP_PKEY_CTX_set_rsa_mgf1_md(rsa_ctx, EVP_sha256()) : 0;
    int rsa_decrypt = rsa_mgf1_md > 0
        ? EVP_PKEY_decrypt(rsa_ctx, rsa_plain, &rsa_plain_len,
                           enc_aes_key, RSA_ENCRYPTED_KEY_LEN) : 0;
    bool rsa_ok = rsa_decrypt > 0;
    if (!rsa_ok) {
        unsigned long error_code = ERR_get_error();
        char error_text[256] = {};
        if (error_code != 0) {
            ERR_error_string_n(error_code, error_text, sizeof(error_text));
        }       
    }
    EVP_PKEY_CTX_free(rsa_ctx);
    EVP_PKEY_free(pkey);
    if (!rsa_ok || rsa_plain_len != sizeof(aes_key)) {
        return false;
    }
    memcpy(aes_key, rsa_plain, sizeof(aes_key));

    // 3. AES-256-GCM 解密
    unsigned char plain[3072] = {};
    int plain_len = 0;
    bool aes_ok = false;
    EVP_CIPHER_CTX* aes_ctx = EVP_CIPHER_CTX_new();
    if (aes_ctx) {
        int len1 = 0, len2 = 0;
        int r1 = EVP_DecryptInit_ex(aes_ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
        int r2 = EVP_CIPHER_CTX_ctrl(aes_ctx, EVP_CTRL_GCM_SET_IVLEN, (int)GCM_IV_LEN, nullptr);
        int r3 = EVP_DecryptInit_ex(aes_ctx, nullptr, nullptr, aes_key, iv);
        int r4 = EVP_DecryptUpdate(aes_ctx, plain, &len1, gcm_data, (int)cipher_len);
        int r5 = EVP_CIPHER_CTX_ctrl(aes_ctx, EVP_CTRL_GCM_SET_TAG, (int)GCM_TAG_LEN, (void*)tag);
        int r6 = EVP_DecryptFinal_ex(aes_ctx, plain + len1, &len2);
        if (r1==1 && r2==1 && r3==1 && r4==1 && r5==1 && r6==1) {
            plain_len = len1 + len2;
            aes_ok = true;
        }
        EVP_CIPHER_CTX_free(aes_ctx);
    }
    if (!aes_ok) {
        return false;
    }
    plain[plain_len] = '\0';

    // 4. 解析 "card_key|machine_code|token|timestamp"
    char* p = (char*)plain;
    char* parts[4] = {};
    int idx = 0;
    parts[idx++] = p;
    while (*p && idx < 4) {
        if (*p == '|') { *p = '\0'; parts[idx++] = p + 1; }
        p++;
    }
    if (idx != 4) {
        return false;
    }

    size_t card_key_len = strlen(parts[0]);
    size_t machine_code_len = strlen(parts[1]);
    size_t token_len = strlen(parts[2]);
    if (card_key_len >= sizeof(out->card_key) ||
        machine_code_len >= sizeof(out->machine_code) ||
        token_len >= sizeof(out->token)) {
        return false;
    }

    // 5. 防重放：时间戳误差不超过 5 分钟
    long ts = atol(parts[3]);
    long now = (long)time(nullptr);
    if (llabs((long long)now - ts) > 300) {
        return false;
    }

    strncpy(out->card_key,     parts[0], sizeof(out->card_key)     - 1);
    strncpy(out->machine_code, parts[1], sizeof(out->machine_code) - 1);
    strncpy(out->token,        parts[2], sizeof(out->token)        - 1);
    return true;
}
