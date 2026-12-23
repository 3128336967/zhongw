#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdint.h>
#include <zlib.h>

#include "loader.h"
#include "payload.h"
#include "chacha20.h"

#define KEY_MASK 0xA5C3E10Fu

static const unsigned int k_obf[8] = {
	0x1cbad691u, 0xb0bfab70u, 0x714cc6ccu, 0x43c8406du,
	0x9f972c1eu, 0xb85191f7u, 0x7ce5af84u, 0xa66b8e3au
};

static void key_build(unsigned char key[32])
{
	int i;

	for (i = 0; i < 8; i++) {
		unsigned int w = k_obf[i] ^ KEY_MASK;

		key[i * 4]     = (unsigned char)(w);
		key[i * 4 + 1] = (unsigned char)(w >> 8);
		key[i * 4 + 2] = (unsigned char)(w >> 16);
		key[i * 4 + 3] = (unsigned char)(w >> 24);
	}
}

static int b64_val(int c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static unsigned char *b64_decode(const char *in, size_t inlen, size_t *outlen)
{
	unsigned char *out;
	size_t cap = inlen / 4 * 3 + 4;
	size_t o = 0;
	unsigned int acc = 0;
	int bits = 0;
	size_t i;

	out = malloc(cap);
	if (!out)
		return NULL;

	for (i = 0; i < inlen; i++) {
		int v = b64_val((unsigned char)in[i]);

		if (v < 0) {
			if (in[i] == '=')
				break;
			continue;
		}
		acc = (acc << 6) | (unsigned int)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (o >= cap)
				break;
			out[o++] = (unsigned char)((acc >> bits) & 0xFF);
		}
	}
	*outlen = o;
	return out;
}

static int current_release(char *buf, size_t cap)
{
	FILE *f;
	const char *force = getenv("QM_KVER_FORCE");
	char line[512];
	char *p, *e;
	size_t n;

	if (force && force[0]) {
		n = strlen(force);
		if (n == 0 || n >= cap)
			return -1;
		memcpy(buf, force, n);
		buf[n] = 0;
		return 0;
	}

	f = fopen("/proc/version", "r");
	if (!f)
		return -1;
	if (!fgets(line, (int)sizeof(line), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);

	p = strstr(line, "version ");
	if (!p)
		return -1;
	p += 8;
	e = strchr(p, ' ');
	n = e ? (size_t)(e - p) : strlen(p);
	if (n == 0 || n >= cap)
		return -1;
	memcpy(buf, p, n);
	buf[n] = 0;
	return 0;
}

static int major_minor(const char *in, char *out, size_t cap)
{
	size_t n = 0;
	int dot = 0;

	if (!in)
		return -1;
	while (in[n] && n + 1 < cap) {
		if (in[n] >= '0' && in[n] <= '9') {
			out[n] = in[n];
			n++;
			continue;
		}
		if (in[n] == '.' && dot == 0) {
			out[n] = '.';
			n++;
			dot = 1;
			continue;
		}
		break;
	}
	if (n == 0)
		return -1;
	out[n] = 0;
	return 0;
}

static long patch_level(const char *in)
{
	long v = 0;
	int seg = 0;

	if (!in)
		return -1;
	while (*in) {
		if (*in == '.') {
			if (++seg == 2) {
				while (*in >= '0' && *in <= '9') {
					v = v * 10 + (*in - '0');
					in++;
				}
				return v;
			}
			v = 0;
			in++;
			continue;
		}
		if (*in < '0' || *in > '9')
			return -1;
		in++;
	}
	return -1;
}

static int ver3(const char *in, long *maj, long *min, long *pat)
{
	long v[3] = { 0, 0, 0 };
	int seg = 0;

	if (!in)
		return -1;
	while (*in) {
		if (*in >= '0' && *in <= '9') {
			v[seg] = v[seg] * 10 + (*in - '0');
			in++;
			continue;
		}
		if (*in == '.' && seg < 2) {
			seg++;
			in++;
			continue;
		}
		break;
	}
	if (seg == 0 && v[0] == 0)
		return -1;
	*maj = v[0];
	*min = v[1];
	*pat = v[2];
	return 0;
}

/*
 * 只把“主.次.补丁”三段都相同的模块当作精确匹配。
 *
 * GKI 模块的 vermagic 还带有厂商后缀（-android14-...），所以不能拿完整
 * uname 字符串比较；但也不能像旧代码那样只比 major.minor 后拿最高补丁
 * 版本，再把 vermagic 改成当前内核 —— 那会让 6.1.155 的模块进 6.1.145
 * 内核，实际可能直接重启。
 */
static int same_version_core(const char *a, const char *b)
{
	long am = -1, ai = -1, ap = -1;
	long bm = -1, bi = -1, bp = -1;

	return ver3(a, &am, &ai, &ap) == 0 &&
	       ver3(b, &bm, &bi, &bp) == 0 &&
	       am == bm && ai == bi && ap == bp;
}

static int ascii_lower(int c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A' + 'a';
	return c;
}

static void copy_lower(char *dst, size_t cap, const char *src)
{
	size_t i = 0;

	if (!cap)
		return;
	for (; src && src[i] && i + 1 < cap; i++)
		dst[i] = (char)ascii_lower((unsigned char)src[i]);
	dst[i] = 0;
}

/*
 * 同一 family+kver 可能有多块不同 SoC 的模块，例如 6.1.145 既有
 * MT6878 的 vivo 专用包，也有 SM8650 的通用 GKI 包。家族后缀
 * vivo-<soc> 只有在运行 SoC 匹配时才允许被基础家族 vivo 选中。
 * QM_SOC_FORCE 仅用于主机 CI 自检，设备上不设置。
 */
static const char *runtime_soc(void)
{
	static char soc[32];
	static int done;
	const char *force;
	FILE *f;
	char buf[256];

	if (done)
		return soc;
	done = 1;

	force = getenv("QM_SOC_FORCE");
	if (force && force[0]) {
		copy_lower(soc, sizeof(soc), force);
		return soc;
	}

	/* 骁龙 8 Gen 3 (SM8650 / pineapple) 的 soc_id 是 557 */
	f = fopen("/sys/devices/soc0/soc_id", "r");
	if (f) {
		if (fgets(buf, sizeof(buf), f) && atoi(buf) == 557)
			snprintf(soc, sizeof(soc), "sm8650");
		fclose(f);
		if (soc[0])
			return soc;
	}

	f = popen("getprop ro.board.platform 2>/dev/null", "r");
	if (f) {
		if (fgets(buf, sizeof(buf), f)) {
			char platform[64];

			copy_lower(platform, sizeof(platform), buf);
			if (strstr(platform, "mt6878"))
				snprintf(soc, sizeof(soc), "mt6878");
			else if (strstr(platform, "pineapple"))
				snprintf(soc, sizeof(soc), "sm8650");
		}
		pclose(f);
		if (soc[0])
			return soc;
	}

	f = fopen("/proc/cpuinfo", "r");
	if (f) {
		while (fgets(buf, sizeof(buf), f)) {
			char line[256];

			copy_lower(line, sizeof(line), buf);
			if (strstr(line, "mt6878")) {
				snprintf(soc, sizeof(soc), "mt6878");
				break;
			}
			if (strstr(line, "sm8650")) {
				snprintf(soc, sizeof(soc), "sm8650");
				break;
			}
		}
		fclose(f);
	}
	return soc;
}

static int payload_family_is_specific(const char *family)
{
	return family && !strncmp(family, "vivo-", 5) && family[5];
}

static int payload_family_allowed(const struct QM_payload *p, const char *family)
{
	const char *pf = p->family ? p->family : "";
	const char *req = family ? family : "";

	if (!strcmp(pf, req))
		return 1;
	if (!strcmp(req, "vivo") && payload_family_is_specific(pf)) {
		const char *soc = runtime_soc();

		return soc[0] && !strcmp(pf + 5, soc);
	}
	return 0;
}

static const struct QM_payload *pick_exact_payload(const char *release,
						   const char *family)
{
	const struct QM_payload *legacy = NULL;
	const char *req = family ? family : "";
	int has_specific = 0;
	int i;

	for (i = 0; i < QM_payload_cnt; i++) {
		const struct QM_payload *p = &QM_payloads[i];
		const char *pf = p->family ? p->family : "";

		if (!p->kver || !same_version_core(p->kver, release))
			continue;

		if (!strcmp(req, "vivo") && payload_family_is_specific(pf)) {
			has_specific = 1;
			if (payload_family_allowed(p, req))
				return p;
			continue;
		}
		if (!strcmp(pf, req)) {
			if (!strcmp(req, "vivo"))
				legacy = p;
			else
				return p;
		}
	}
	if (!strcmp(req, "vivo") && !has_specific && legacy)
		return legacy;
	return NULL;
}

static const struct QM_payload *pick_payload(const char *release, const char *family)
{
	char want[8];
	const struct QM_payload *exact = NULL;
	const struct QM_payload *loose = NULL;
	const struct QM_payload *major = NULL;
	long loose_patch = -1;
	long rel_maj = -1, rel_min = -1, rel_pat = -1;
	long major_min_gap = -1;
	long major_patch = -1;
	int i;

	if (major_minor(release, want, sizeof(want)) != 0)
		return NULL;
	ver3(release, &rel_maj, &rel_min, &rel_pat);

	for (i = 0; i < QM_payload_cnt; i++) {
		char have[8];
		const struct QM_payload *p = &QM_payloads[i];

		if (!p->kver)
			continue;
		/* family 必须一致：vivo 专用包只在 vivo/iQOO 机型上用 */
		if (!payload_family_allowed(p, family))
			continue;
		if (!strcmp(p->kver, release)) {
			exact = p;
			continue;
		}
		if (major_minor(p->kver, have, sizeof(have)) != 0)
			continue;

		if (!strcmp(have, want)) {
			long pl = patch_level(p->kver);

			if (pl > loose_patch) {
				loose_patch = pl;
				loose = p;
			}
			continue;
		}

		if (rel_maj >= 0) {
			long hmaj = -1, hmin = -1, hpat = -1;
			long gap, pl;

			if (ver3(p->kver, &hmaj, &hmin, &hpat) != 0)
				continue;
			if (hmaj != rel_maj)
				continue;
			if (rel_maj < 5) {
				long rv = rel_maj * 1000000 + rel_min * 1000 + rel_pat;
				long hv = hmaj * 1000000 + hmin * 1000 + hpat;
				gap = (hv > rv ? hv - rv : rv - hv) / 1000 + 1;
			} else {
				gap = hmin > rel_min ? hmin - rel_min : rel_min - hmin;
			}
			pl = hpat;
			if (major_min_gap < 0 || gap < major_min_gap ||
			    (gap == major_min_gap && pl > major_patch)) {
				major_min_gap = gap;
				major_patch = pl;
				major = p;
			}
		}
	}
	if (exact)
		return exact;
	if (loose)
		return loose;
	return major;
}

struct modinfo_loc {
	size_t sh;
	size_t off;
	size_t size;
};

static int find_modinfo(const unsigned char *buf, size_t len, struct modinfo_loc *loc)
{
	uint64_t shoff;
	uint16_t shentsize, shnum, shstrndx;
	size_t names;
	uint64_t i;

	if (len < 64 || buf[0] != 0x7f || buf[1] != 'E' ||
	    buf[2] != 'L' || buf[3] != 'F')
		return -1;
	if (buf[4] != 2 || buf[5] != 1)
		return -1;

	memcpy(&shoff, buf + 0x28, 8);
	memcpy(&shentsize, buf + 0x3A, 2);
	memcpy(&shnum, buf + 0x3C, 2);
	memcpy(&shstrndx, buf + 0x3E, 2);
	if (shentsize < 64 || shnum == 0 || shstrndx >= shnum)
		return -1;
	if (shoff + (uint64_t)shentsize * shnum > len)
		return -1;

	{
		size_t tab = (size_t)(shoff + (uint64_t)shentsize * shstrndx);

		memcpy(&names, buf + tab + 0x18, 8);
		if (names >= len)
			return -1;
	}

	for (i = 0; i < shnum; i++) {
		size_t sh = (size_t)(shoff + i * shentsize);
		uint32_t nameoff;
		uint64_t off, size;
		const char *nm;

		memcpy(&nameoff, buf + sh, 4);
		memcpy(&off, buf + sh + 0x18, 8);
		memcpy(&size, buf + sh + 0x20, 8);
		if (names + nameoff >= len)
			continue;
		nm = (const char *)(buf + names + nameoff);
		if (strcmp(nm, ".modinfo") != 0)
			continue;
		if (off > len || off + size > len)
			return -1;
		loc->sh = sh;
		loc->off = (size_t)off;
		loc->size = (size_t)size;
		return 0;
	}
	return -1;
}

static unsigned char *fix_vermagic(unsigned char *buf, size_t *lenp, const char *release)
{
	const char *tag = "vermagic=";
	size_t taglen = strlen(tag);
	size_t devlen = strlen(release);
	struct modinfo_loc ml;
	unsigned char *val;
	const unsigned char *suf;
	char sufbuf[128];
	size_t toklen = 0, suflen, newlen;
	size_t pos, end, bn = 0, newoff, cap;
	unsigned char *blob, *nb;
	uint64_t o64, s64;

	val = memmem(buf, *lenp, tag, taglen);
	if (!val)
		return buf;
	val += taglen;

	while (val + toklen < buf + *lenp && val[toklen] != ' ' && val[toklen] != 0)
		toklen++;
	if (val + toklen >= buf + *lenp)
		return buf;

	suflen = strnlen((const char *)(val + toklen),
			 (size_t)(buf + *lenp - (val + toklen)));
	if (suflen >= sizeof(sufbuf))
		return buf;
	memcpy(sufbuf, val + toklen, suflen);
	sufbuf[suflen] = 0;
	suf = (const unsigned char *)sufbuf;
	newlen = devlen + suflen;

	if (toklen == devlen && !memcmp(val, release, devlen))
		return buf;

	if (devlen <= toklen) {
		memcpy(val, release, devlen);
		memcpy(val + devlen, suf, suflen);
		val[newlen] = 0;
		return buf;
	}

	if (find_modinfo(buf, *lenp, &ml) != 0)
		return buf;

	if ((size_t)(val - buf) + newlen + 1 <= ml.off + ml.size) {
		memcpy(val, release, devlen);
		memcpy(val + devlen, suf, suflen);
		val[newlen] = 0;
		return buf;
	}

	cap = ml.size + devlen + suflen + 128;
	blob = malloc(cap);
	if (!blob)
		return buf;

	pos = ml.off;
	end = ml.off + ml.size;
	while (pos < end) {
		const unsigned char *e = buf + pos;
		size_t elen = strnlen((const char *)e, end - pos);

		if (elen == 0)
			break;
		if (!strncmp((const char *)e, tag, taglen)) {
			bn += (size_t)snprintf((char *)blob + bn, cap - bn,
					       "%s%s%s", tag, release,
					       (const char *)suf) + 1;
		} else {
			memcpy(blob + bn, e, elen);
			bn += elen;
			blob[bn++] = 0;
		}
		pos += elen + 1;
	}
	while (bn & 7)
		blob[bn++] = 0;

	newoff = (*lenp + 7) & ~(size_t)7;
	nb = realloc(buf, newoff + bn);
	if (!nb) {
		free(blob);
		return buf;
	}
	memset(nb + *lenp, 0, newoff - *lenp);
	memcpy(nb + newoff, blob, bn);
	free(blob);

	o64 = newoff;
	s64 = bn;
	memcpy(nb + ml.sh + 0x18, &o64, 8);
	memcpy(nb + ml.sh + 0x20, &s64, 8);

	*lenp = newoff + bn;
	return nb;
}

const char *QM_payload_family = "";

void QM_payload_set_family(const char *fam)
{
	QM_payload_family = fam ? fam : "";
}

static int payload_read_image(const struct QM_payload **hit_out,
			      unsigned char **buf_out, size_t *len_out)
{
	char release[128];
	const struct QM_payload *hit;
	unsigned char key[32];
	unsigned char *plain = NULL;
	size_t plainlen = 0;
	int i;

	if (QM_payload_cnt <= 0)
		return WPE_NO_PAYLOAD;

	if (current_release(release, sizeof(release)) != 0)
		return WPE_NO_MATCH;

	/*
	 * 默认只接受与当前内核补丁号精确相同的模块。旧的跨版本回退会把
	 * 6.1.155 通用模块加载到 6.1.145 的 vivo 内核上（vermagic 可以被
	 * fix_vermagic 改写，内核版本校验于是被绕过），这是“刷入直接重启”
	 * 的高风险路径。只有显式设置 QM_ALLOW_CROSS_VERSION=1 才允许回退。
	 */
	const char *allow = getenv("QM_ALLOW_CROSS_VERSION");
	int allow_cross = allow && allow[0] == '1';

	hit = pick_exact_payload(release, QM_payload_family);
	if (!hit && allow_cross)
		hit = pick_payload(release, QM_payload_family);

	if (!hit) {
		printf("\033[31m[+] 没有与 %s 精确匹配的载荷 (family=%s), 已拒绝加载。可用: ",
		       release,
		       (QM_payload_family && QM_payload_family[0]) ? QM_payload_family : "通用");
		for (i = 0; i < QM_payload_cnt; i++)
			printf("%s(%s) ", QM_payloads[i].kver,
			       (QM_payloads[i].family && QM_payloads[i].family[0])
				       ? QM_payloads[i].family : "通用");
		printf("\033[0m\n");
		return WPE_NO_MATCH;
	}
	if (!same_version_core(hit->kver, release)) {
		printf("\033[31m[+] 警告: 将加载与当前内核版本不匹配的模块 %s; "
		       "已设置 QM_ALLOW_CROSS_VERSION=1，若重启请移除该环境变量\033[0m\n",
		       hit->kver);
	}

	plain = b64_decode(hit->b64, strlen(hit->b64), &plainlen);
	if (!plain)
		return WPE_BAD_B64;
	if (plainlen != hit->size) {
		printf("[+] 解出来 %zu 字节, 头部声明 %u\n", plainlen, hit->size);
		free(plain);
		return WPE_BAD_SIZE;
	}

	key_build(key);
	chacha20_xor(plain, plainlen, key, hit->nonce);
	memset(key, 0, sizeof(key));

	/* 载荷在 mkpayload.py 里是「先 gzip 再 ChaCha20」，所以解完密得到的是
	 * gzip 流，不是 ELF。这里用 zlib 在进程内解压，不依赖设备的 toybox
	 * gzip，也不写临时 .gz 文件。ELF 校验必须放在解压之后。 */
	if (hit->osize && hit->size != hit->osize) {
		unsigned char *out;
		z_stream zs;
		int zr;

		if (plainlen < 2 || plain[0] != 0x1f || plain[1] != 0x8b) {
			unsigned int a = plainlen > 0 ? plain[0] : 0;
			unsigned int b = plainlen > 1 ? plain[1] : 0;

			printf("\033[31m[+]\033[0m 载荷不是 gzip 流: 头 %02x %02x, %zu 字节\n",
			       a, b, plainlen);
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_BAD_SIZE;
		}

		out = malloc(hit->osize);
		if (!out) {
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_IO;
		}
		memset(&zs, 0, sizeof(zs));
		zs.next_in = plain;
		zs.avail_in = (uInt)plainlen;
		zs.next_out = out;
		zs.avail_out = (uInt)hit->osize;
		zr = inflateInit2(&zs, 15 + 16);
		if (zr == Z_OK) {
			zr = inflate(&zs, Z_FINISH);
			if (zr == Z_STREAM_END && zs.total_out == hit->osize) {
				inflateEnd(&zs);
				memset(plain, 0, plainlen);
				free(plain);
				plain = out;
				plainlen = hit->osize;
				out = NULL;
			} else {
				printf("[+] zlib 解压失败: zr=%d, out=%lu/%u\n",
				       zr, (unsigned long)zs.total_out, hit->osize);
				inflateEnd(&zs);
			}
		} else {
			printf("[+] zlib 初始化失败: %d\n", zr);
		}
		if (out) {
			memset(out, 0, hit->osize);
			free(out);
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_IO;
		}
	}

	/* 到这里 plain 才是最终要 init_module 加载的 .ko，必须是 AArch64 ELF */
	if (plainlen < 64 || memcmp(plain, "\177ELF", 4) != 0) {
		unsigned int a = plainlen > 0 ? plain[0] : 0;
		unsigned int b = plainlen > 1 ? plain[1] : 0;
		unsigned int c = plainlen > 2 ? plain[2] : 0;
		unsigned int d = plainlen > 3 ? plain[3] : 0;

		printf("\033[31m[+]\033[0m 解出来不是 ELF: 头 %02x %02x %02x %02x, %zu 字节\n",
		       a, b, c, d, plainlen);
		memset(plain, 0, plainlen);
		free(plain);
		return WPE_BAD_SIZE;
	}
	{
		unsigned int mach = (unsigned int)plain[18] | ((unsigned int)plain[19] << 8);

		if (mach != 0xb7)
			printf("\033[33m[+]\033[0m e_machine=0x%x, 期望 0xb7 (AArch64)\n", mach);
	}

	plain = fix_vermagic(plain, &plainlen, release);
	if (!plain)
		return WPE_IO;

	*hit_out = hit;
	*buf_out = plain;
	*len_out = plainlen;
	return WPE_OK;
}

int QM_payload_has_exact(const char *family)
{
	char release[128];

	if (current_release(release, sizeof(release)) != 0)
		return 0;
	return pick_exact_payload(release, family) != NULL;
}

int QM_payload_get_image(unsigned char **buf, size_t *len)
{
	const struct QM_payload *hit = NULL;
	int rc;

	if (!buf || !len)
		return WPE_IO;
	rc = payload_read_image(&hit, buf, len);
	if (rc == WPE_OK)
		printf("\033[36m[+]\033[0m 载荷 \033[32m%s\033[0m (%s) → 内存 (%zu 字节)\n",
		       hit->kver,
		       (hit->family && hit->family[0]) ? hit->family : "通用",
		       *len);
	return rc;
}
