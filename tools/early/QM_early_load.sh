#!/system/bin/sh
# QM 早期加载模板（Magisk post-fs-data.d / KernelSU post-fs-data）。
#
# 目的：在 oplus_kohashpro 把 boot_stage 置 1 之前加载 QM，避开 ColorOS
# oplus_kernel_security_check 的 load_module 哈希事件。post-fs-data 阶段
# sys.boot_completed 仍为 0。
#
# 这不是免授权的启动器：QM_flash 仍需要 --auth blob。请由你的启动器把
# blob 放到 QM_AUTH_FILE（默认 /data/local/tmp/QM.auth，root 0600），或
# 通过 QM_AUTH 环境变量传入，并按你的实际启动方式调整 QM_BIN/QM_ARGS。
#
# 先手工成功刷入一次，生成 /data/local/tmp/QM.cfg；脚本会以 "1"
# （沿用上次配置）驱动 QM_flash 非交互加载。若 gyro=0，它还会再问一次，
# 这里用 EOF 让 ask01 取默认值，随后直接进入 do_load。

set -u

QM_BIN="${QM_BIN:-/data/local/tmp/QM_flash}"
CFG="${QM_CFG:-/data/local/tmp/QM.cfg}"
AUTH_FILE="${QM_AUTH_FILE:-/data/local/tmp/QM.auth}"
LOG="${QM_EARLY_LOG:-/data/local/tmp/qm_early.log}"
AUTH="${QM_AUTH:-}"
QM_ARGS="${QM_ARGS:-}"

[ -x "$QM_BIN" ] || exit 0
[ -f "$CFG" ] || exit 0
if [ -z "$AUTH" ] && [ -f "$AUTH_FILE" ]; then
    AUTH="$(cat "$AUTH_FILE" 2>/dev/null)"
fi

# 若需要停用 OEM SecureGuard（它不是必须的；见 README 风险），可设：
# QM_RMMOD_SECUREGUARD=1，在 post-fs-data 之前/期间尝试非强制卸载。
if [ "${QM_RMMOD_SECUREGUARD:-0}" = "1" ]; then
    rmmod oplus_secure_guard_new 2>/dev/null
fi

{
    echo "=== $(date) boot_completed=$(getprop sys.boot_completed 2>/dev/null) ==="
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        echo "warning: boot_completed=1，已错过早期窗口；load_module 哈希可能已记录"
    fi
    if [ -n "$AUTH" ]; then
        # shellcheck disable=SC2086
        printf '1\n' | "$QM_BIN" --auth "$AUTH" $QM_ARGS
    else
        # QM_flash 会要求 --auth 并以 -2 退出；这里保留日志便于排查
        # shellcheck disable=SC2086
        printf '1\n' | "$QM_BIN" $QM_ARGS
    fi
    echo "=== rc=$? ==="
} >> "$LOG" 2>&1
