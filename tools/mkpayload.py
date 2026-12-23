#!/usr/bin/env python3
"""把编译好的 QM-<ver>.ko 加密 + base64 内嵌成 payload.c

用法:
    python3 tools/mkpayload.py dist/*.ko -o tools/flasher/jni/payload.c

加密: ChaCha20 (RFC 7539), 每条独立随机 nonce。
密钥是编译期常量, 这点必须说清楚 —— 它挡的是 strings/解包直接拿走 ko,
挡不住把二进制拖进 IDA 把 key 挖出来。真正的秘密只能来自外部输入。
"""
import argparse
import base64
import gzip
import os
import re
import struct
import sys

# 32 字节主密钥。改这里要同步改 tools/flasher/jni/loader.c 里的 k_obf。
KEY = bytes([
    0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c, 0x15,
    0xc3, 0x27, 0x8f, 0xd4, 0x62, 0xa1, 0x0b, 0xe6,
    0x11, 0xcd, 0x54, 0x3a, 0xf8, 0x70, 0x92, 0x1d,
    0x8b, 0x4e, 0x26, 0xd9, 0x35, 0x6f, 0xa8, 0x03,
])
# C 侧存的是 key 每 4 字节异或这个掩码
MASK = 0xA5C3E10F


# ---------- ChaCha20 ----------
def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl(x[b], 7)


def _block(key, nonce, counter):
    st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    st += list(struct.unpack('<8I', key))
    st += [counter]
    st += list(struct.unpack('<3I', nonce))
    x = list(st)
    for _ in range(10):
        _qr(x, 0, 4, 8, 12); _qr(x, 1, 5, 9, 13)
        _qr(x, 2, 6, 10, 14); _qr(x, 3, 7, 11, 15)
        _qr(x, 0, 5, 10, 15); _qr(x, 1, 6, 11, 12)
        _qr(x, 2, 7, 8, 13); _qr(x, 3, 4, 9, 14)
    return struct.pack('<16I', *[(x[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(data, key, nonce):
    out = bytearray(data)
    off = 0
    ctr = 1
    while off < len(out):
        ks = _block(key, nonce, ctr)
        ctr += 1
        n = min(64, len(out) - off)
        for i in range(n):
            out[off + i] ^= ks[i]
        off += n
    return bytes(out)


# ---------- ko 元信息 ----------
def read_vermagic(path):
    with open(path, 'rb') as f:
        blob = f.read()
    m = re.search(rb'vermagic=([^\x00\n]+)', blob)
    if not m:
        return None
    return m.group(1).decode('utf-8', 'replace').strip()


def kernel_short(vermagic):
    """vermagic 第一段是内核版本, 如 6.6.118-android15-8-gxxxx → 6.6.118"""
    head = vermagic.split(' ')[0]
    return head.split('-')[0]


def kver_from_name(path):
    base = os.path.basename(path)
    m = re.search(r'QM-([0-9]+\.[0-9]+(\.[0-9]+)?)\.ko$', base)
    return m.group(1) if m else None


def family_from_path(path):
    """vivo/iQOO 专用包按 artifact 目录名或文件名前缀区分。

    CI 下载 artifact 时不合并目录，例如:
        dist/QM-vivo-6.1.145/QM-6.1.145.ko
        dist/QM-vivo-sm8650-6.1.145/QM-6.1.145.ko
    本地手工构建也可直接给文件加 vivo- 前缀:
        vivo-QM-6.1.145.ko

    6.1.145 同时存在 MT6878 专用包和 SM8650 的通用 GKI 内核，
    按设备 SoC 区分的包会标成 vivo-<soc>。像 vivo-6.1.145 这种
    后面直接跟版本号的旧目录仍保持家族 vivo，避免把版本号误认成 SoC。
    """
    for part in os.path.normpath(path).replace("\\", "/").split("/"):
        p = part.lower()
        if p.startswith("qm-"):
            p = p[3:]
        if p == "vivo":
            return "vivo"
        if p.startswith("vivo-"):
            # vivo-sm8650-6.1.145 -> vivo-sm8650
            # vivo-6.1.145        -> vivo（版本号不是平台名）
            # vivo-QM-6.1.145.ko  -> vivo（本地手工构建文件名）
            m = re.match(r"([a-z][a-z0-9]*)-", p[5:])
            if m and m.group(1) != "qm":
                return "vivo-" + m.group(1)
            return "vivo"
    return ""


# ---------- 生成 ----------
def c_bytes(data, per_line=16, indent='\t'):
    lines = []
    for i in range(0, len(data), per_line):
        chunk = data[i:i + per_line]
        lines.append(indent + ','.join('0x%02x' % b for b in chunk) + ',')
    return '\n'.join(lines)


def emit(entries, out_path):
    hdr = []
    hdr.append('/* 自动生成, 勿手改。源: tools/mkpayload.py */')
    hdr.append('#include <stdint.h>')
    hdr.append('#include "payload.h"')
    hdr.append('')

    body = []
    for i, e in enumerate(entries):
        body.append('__attribute__((used, section(".QM_payload"), aligned(8)))\n')
        body.append('static const char b64_%d[] =\n' % i)
        # base64 每 100 字符一行, 避免单行过长
        s = base64.b64encode(e['cipher']).decode()
        for j in range(0, len(s), 100):
            body.append('\t"%s"\n' % s[j:j + 100])
        body.append(';\n\n')

    rows = []
    for i, e in enumerate(entries):
        nonce = ','.join('0x%02x' % b for b in e['nonce'])
        rows.append('\t{ "%s", "%s", "%s", %du, %du, { %s }, b64_%d },'
                    % (e.get('family', ''), e['kver'],
                       e['vermagic'].replace('"', ''), e['size'], e['osize'],
                       nonce, i))

    src = '\n'.join(hdr) + '\n' + ''.join(body)
    src += '__attribute__((used, section(".QM_payload"), aligned(8)))\n'
    src += 'const struct QM_payload QM_payloads[] = {\n'
    src += '\n'.join(rows) + '\n};\n\n'
    src += '__attribute__((used, section(".QM_payload"), aligned(8)))\n'
    src += 'const int QM_payload_cnt = %d;\n' % len(entries)

    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(src)
    return len(src)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('ko', nargs='+')
    ap.add_argument('-o', '--out', default='tools/flasher/jni/payload.c')
    args = ap.parse_args()

    entries = []
    for path in args.ko:
        vm = read_vermagic(path)
        vm_kver = kernel_short(vm) if vm else None
        name_kver = kver_from_name(path)
        if not vm or not vm_kver:
            print('[!] 跳过 %s: 读不到 vermagic' % path, file=sys.stderr)
            continue
        if name_kver and name_kver != vm_kver:
            print('[x] %s 文件名版本 %s 与 vermagic 版本 %s 不一致，拒绝打包'
                  % (path, name_kver, vm_kver), file=sys.stderr)
            return 1
        # 选择器按 vermagic 的 %d.%d.%d 精确匹配；文件名只作展示。
        kver = vm_kver
        plain = open(path, 'rb').read()
        # 先 gzip 再加密：ko 里大量符号表/模板可压到 1/3 左右，
        # 设备侧解压后直接 init_module，加载行为与未压缩完全一致
        packed = gzip.compress(plain, 9)
        nonce = os.urandom(12)
        cipher = chacha20_xor(packed, KEY, nonce)
        fam = family_from_path(path)
        entries.append(dict(family=fam, kver=kver, vermagic=vm,
                            size=len(packed), osize=len(plain),
                            nonce=nonce, cipher=cipher))
        print('[OK] %-28s kver=%-12s %d -> %d 字节(gzip)' % (os.path.basename(path), kver, len(plain), len(packed)))

    if not entries:
        print('[x] 没有任何 ko 可用', file=sys.stderr)
        return 1

    # 同 (family, kver) 只留一条
    seen = {}
    for e in entries:
        seen[(e.get('family', ''), e['kver'])] = e
    entries = list(seen.values())

    n = emit(entries, args.out)
    print('[OK] %s: %d 条, %d 字节' % (args.out, len(entries), n))
    return 0


if __name__ == '__main__':
    sys.exit(main())
