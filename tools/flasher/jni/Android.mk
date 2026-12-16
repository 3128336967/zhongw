# QM 驱动刷入器 — 可执行 ELF, 不是 .so
#
# AIDE: 项目根目录下就是 jni/, 直接 Build 即可
#       产物 libs/arm64-v8a/QM_flash
# 命令行: ndk-build NDK_PROJECT_PATH=.. APP_BUILD_SCRIPT=Android.mk \
#                   NDK_APPLICATION_MK=Application.mk

LOCAL_PATH := $(call my-dir)

# ---- 认证 SDK 与 OpenSSL 预编译静态库 ----
include $(CLEAR_VARS)
LOCAL_MODULE    := QM_auth_sdk
LOCAL_SRC_FILES := libauth_sdk.a
include $(PREBUILT_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE    := QM_crypto
LOCAL_SRC_FILES := libcrypto.a
LOCAL_EXPORT_C_INCLUDES := $(LOCAL_PATH)/openssl/include
include $(PREBUILT_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE    := QM_ssl
LOCAL_SRC_FILES := libssl.a
LOCAL_EXPORT_C_INCLUDES := $(LOCAL_PATH)/openssl/include
include $(PREBUILT_STATIC_LIBRARY)

# ---- 刷入器主体: C 主体 + C++ 认证解密包装 ----
include $(CLEAR_VARS)
LOCAL_MODULE    := QM_flash
LOCAL_SRC_FILES := main.c loader.c chacha20.c payload.c auth_decrypt.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/openssl/include
LOCAL_CFLAGS    := -Os -Wall -Wextra -Wno-unused-parameter
LOCAL_CONLYFLAGS := -std=gnu11
LOCAL_CPPFLAGS  := -std=gnu++17 -Wall -Wextra -Wno-unused-parameter
LOCAL_CPP_FEATURES := exceptions
LOCAL_STATIC_LIBRARIES := QM_auth_sdk QM_ssl QM_crypto
LOCAL_LDLIBS    := -lz -llog -ldl
LOCAL_LDFLAGS   := -Wl,--gc-sections \
                   -Wl,--undefined=QM_payloads \
                   -Wl,--undefined=QM_payload_cnt
LOCAL_MODULE_TAGS := optional
include $(BUILD_EXECUTABLE)
