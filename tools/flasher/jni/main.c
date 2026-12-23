#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <fcntl.h>

#include "loader.h"
#include "payload.h"
#include "auth_sdk.h"
#include "auth_payload_c.h"

#define MOD_NAME       "QM"

#define QM_RT_FD_BASE       0x5A0u
#define QM_RT_FD_PROBE      0x69Fu
#define QM_CHAN_PROBE_OK    0x57434F4Eu
#define QM_HOOK_PROBE_OLD   0x57444F4Eu
#define QM_OP_CHAN_INFO     (0x574E0000u + 0x65u)
#define QM_CHAN_INFO_MAGIC  0x514D0002u

/* 与 kernel/hookch.h 的 struct QM_rt_hdr 布局一致 */
struct qm_rt_hdr {
	uint32_t pid;
	uint32_t pad;
	uint64_t a;
	uint64_t b;
	uint64_t c;
} __attribute__((packed));

#ifndef SYS_delete_module
#ifdef __NR_delete_module
#define SYS_delete_module __NR_delete_module
#endif
#endif

#define K_RST "\033[0m"
#define K_BLD "\033[1m"
#define K_DIM "\033[2m"
#define K_CYA "\033[36m"
#define K_GRN "\033[32m"
#define K_YEL "\033[33m"
#define K_RED "\033[31m"
#define K_MAG "\033[35m"
#define K_BLU "\033[34m"
#define K_CYN "\033[96m"
#define K_WHT "\033[97m"
#define K_GRY "\033[90m"
#define K_BGCYA "\033[46m"
#define K_BGBLU "\033[44m"
#define K_UND "\033[4m"

#define TAG K_CYA "[+]" K_RST

/*
 * 启动器把授权 blob 通过 --auth <blob> 传进来。
 * 兼容 "--auth=blob" 写法，也不限定它必须排在第 1、2 位。
 */
static const char *find_auth_blob(int argc, char **argv)
{
	int i;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--auth")) {
			if (i + 1 < argc)
				return argv[i + 1];
			return NULL;
		}
		if (!strncmp(argv[i], "--auth=", 7))
			return argv[i] + 7;
	}
	return NULL;
}

/* 把一个参数按 shell 规则追加到 dst，用于 su 重执行时原样带过去 */
static void append_quoted_arg(char *dst, size_t cap, const char *arg)
{
	size_t n = strlen(dst);
	const char *p;

	if (n + 4 >= cap)
		return;
	dst[n++] = ' ';
	dst[n++] = '\'';
	for (p = arg; *p; p++) {
		if (n + 6 >= cap)
			break;
		if (*p == '\'') {
			memcpy(dst + n, "'\\''", 4);
			n += 4;
		} else {
			dst[n++] = *p;
		}
	}
	dst[n++] = '\'';
	dst[n] = '\0';
}

static void banner(int argc, char **argv)
{
	const char *blob = find_auth_blob(argc, argv);

    if (!auth_init("SK_1c14f6abfeba1bdb2cf41d2273bb8bf7", "WangDaXia2026SecretKey!@#$%^"))
    {
        fprintf(stderr, "[auth] SDK 初始化失败\n");
        exit(-1);
    }

    // 授权 blob 由启动器用 RSA 公钥加密后通过 --auth 传入
    if (!blob || !blob[0])
    {
        fprintf(stderr, "[auth] 启动器没有传授权 blob（需要 --auth <blob> 参数）\n");
        exit(-2);
    }

    auth_payload_t payload = {0};
    if (!auth_decrypt_payload_c(blob, &payload))
    {
        fprintf(stderr, "[auth] 授权 blob 解密失败（可能被截断或公钥不匹配）\n");
        exit(-1);
    }

    if (!auth_verify_direct(payload.card_key, payload.token, payload.machine_code))
    {
        fprintf(stderr, "验证失败\n");
        exit(-1);
    }
    
    fprintf(stderr, "[auth] 验证成功\n");
    fputs(K_MAG "<<<Welcome to QM Ver.1.0 load Driver>>>" K_RST, stdout);
	fputs(K_CYA K_BLD
	      "\n"
          " ██████╗ ███      ███╗\n"
          "██╔  ═██╗████  ████║\n"
          "██║    ██║██ ████ ██║\n"
          "██ ▄▄ ██║██║ ██╔ ██║\n"
          " ██████╔ ██║ ╚═╝ ██║\n"
          " ╚  ══▀▀═╝ ╚═╝     ╚═╝  \n"
	      K_RST, stdout);
	fputs(TAG " " K_MAG "[QM]" K_RST "\n\n", stdout);
	fflush(stdout);
}

static void klog(const char *color, const char *fmt, ...)
{
	va_list ap;

	fputs(TAG " ", stdout);
	fputs(color, stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fputs(K_RST "\n", stdout);
	fflush(stdout);
}

#define k_ok(...)   klog(K_GRN, __VA_ARGS__)

static void section(const char *title)
{
	printf("\n" K_BLD "%s" K_RST "\n", title);
	fflush(stdout);
}
#define k_info(...) klog(K_CYA, __VA_ARGS__)
#define k_warn(...) klog(K_YEL, __VA_ARGS__)
#define k_err(...)  klog(K_RED, __VA_ARGS__)
#define k_dim(...)  klog(K_DIM, __VA_ARGS__)

struct cfg {
	int  hide_driver;
	int  hide_pid;
	int  hide_gpu;
	int  oppo_backdoor;
	int  force_load;
	int  gyro;
	int  paras;
	int  transport;	/* 1=hook 通道(ioctl) 2=共享页(QM) */
	int  touch;	/* 1=开启触摸注入 */
	int  touch_mode;	/* 0=接管真实触摸 1=新建虚拟触控 */
	int  use_vivo;	/* 1=VIVO/iQOO 专用模块 0=通用 -1=未保存，按机型判断 */
};

static int brand_is_oppo(void)
{
	FILE *pf = popen("getprop ro.product.brand 2>/dev/null; "
			 "getprop ro.product.manufacturer 2>/dev/null", "r");
	char b[256] = {0};
	int hit = 0;

	if (!pf)
		return 0;
	while (fgets(b, sizeof(b), pf)) {
		if (strcasestr(b, "oppo") || strcasestr(b, "oneplus") ||
		    strcasestr(b, "oplus") || strcasestr(b, "realme")) {
			hit = 1;
			break;
		}
	}
	pclose(pf);
	return hit;
}

static int brand_is_vivo(void)
{
	FILE *pf = popen("getprop ro.product.brand 2>/dev/null; "
			 "getprop ro.product.manufacturer 2>/dev/null", "r");
	char b[256] = {0};
	int hit = 0;

	if (!pf)
		return 0;
	while (fgets(b, sizeof(b), pf)) {
		if (strcasestr(b, "vivo") || strcasestr(b, "iqoo")) {
			hit = 1;
			break;
		}
	}
	pclose(pf);
	return hit;
}

/* 只有当前内核版本在 payload 中确有同版本的 vivo 专用模块时才自动选 vivo */
static int vivo_payload_exact(void)
{
	struct utsname u;
	int maj, min, pat, i;

	if (uname(&u) != 0)
		return 0;
	if (sscanf(u.release, "%d.%d.%d", &maj, &min, &pat) != 3)
		return 0;
	for (i = 0; i < QM_payload_cnt; i++) {
		const struct QM_payload *p = &QM_payloads[i];
		int pmaj, pmin, ppat;

		if (!p->family || strcmp(p->family, "vivo"))
			continue;
		if (sscanf(p->kver, "%d.%d.%d", &pmaj, &pmin, &ppat) == 3 &&
		    pmaj == maj && pmin == min && ppat == pat)
			return 1;
	}
	return 0;
}

static void cfg_defaults(struct cfg *c)
{
	memset(c, 0, sizeof(*c));
	c->transport    = 1;
	c->touch        = 1;
	c->touch_mode   = 0;
	c->hide_driver   = 1;
	c->hide_pid      = 1;
	c->hide_gpu      = 1;
	c->oppo_backdoor = 1;
	c->force_load    = 1;
	c->gyro          = 1;
	c->paras         = 0;
	c->use_vivo      = -1;
}

static int read_line(char *buf, size_t cap)
{
	size_t n;

	if (!fgets(buf, (int)cap, stdin))
		return -1;
	n = strlen(buf);
	while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
		     buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		buf[--n] = 0;
	return 0;
}

static int ask01(const char *title, int def)
{
	char line[32];
	int v;

	printf(TAG " " K_YEL "%s" K_RST " " K_DIM "是否开启 [0-关/1-开] 默认:%d：" K_RST,
	       title, def);
	fflush(stdout);
	if (read_line(line, sizeof(line)) < 0)
		return def;
	if (!line[0])
		return def;
	v = atoi(line);
	return (v == 0 || v == 1) ? v : def;
}

static int ask_yn(const char *title, int def)
{
	char line[32];

	printf(TAG " " K_YEL "%s" K_RST " " K_DIM "[1-是/2-否] 默认:%d：" K_RST,
	       title, def);
	fflush(stdout);
	if (read_line(line, sizeof(line)) != 0 || !line[0])
		return def;
	return line[0] == '1';
}

static const char *kParasArg[]  = { "off", "uring" };
/* 通道选择：1=hook(ioctl) 2=共享页(QM)；共享页不挂 hook，最稳 */
static const char *kTransportName[] = {
	"ioctl-hook(内联/kprobe)",
	"共享页(QM, 不挂 hook)",
};
static const char *kParasName[] = {
	"PrctlHook",
	"io_uring寄生",
};
#define PARAS_CNT ((int)(sizeof(kParasArg) / sizeof(kParasArg[0])))

static void choose_comm(struct cfg *c)
{
	char line[32];
	int i, v;
	int cur = (c->paras >= 0 && c->paras < PARAS_CNT) ? c->paras : 0;

	/* 旧配置里 uring=3 / zygote=1 / netd=2，这里统一映射到新菜单 */
	if (c->paras >= 1 && c->paras <= 3)
		cur = 1;

	printf(TAG " " K_YEL "通讯：" K_RST);
	for (i = 0; i < PARAS_CNT; i++) {
		printf("%s(%d)%s", kParasName[i], i, (i + 1 < PARAS_CNT) ? " " : "");
	}
	printf("\n");
	printf(TAG " " K_YEL "请选择你需要的通讯方式" K_RST
	       " " K_DIM "[0-%d] 默认:%d：" K_RST, PARAS_CNT - 1, cur);
	fflush(stdout);

	if (read_line(line, sizeof(line)) < 0 || !line[0])
		return;
	v = atoi(line);
	if (v >= 0 && v < PARAS_CNT)
		c->paras = v;
}

/*
 * 配置路径由启动器通过 QM_CFG_PATH 传入应用私有 code_cache 目录；
 * 未传入时不读写配置，避免落到公共临时目录。
 */
static const char *cfg_path(void)
{
	const char *path = getenv("QM_CFG_PATH");

	return (path && path[0]) ? path : NULL;
}

static void load_cfg(struct cfg *c)
{
	const char *path = cfg_path();
	FILE *f;
	char line[256];

	if (!path)
		return;
	f = fopen(path, "r");
	if (!f)
		return;
	while (fgets(line, (int)sizeof(line), f)) {
		char *eq = strchr(line, '=');
		char *v;
		size_t n;

		if (!eq)
			continue;
		*eq = 0;
		v = eq + 1;
		n = strlen(v);
		while (n && (v[n - 1] == '\n' || v[n - 1] == '\r'))
			v[--n] = 0;

		if      (!strcmp(line, "hide_driver"))   c->hide_driver   = atoi(v) != 0;
		else if (!strcmp(line, "hide_pid"))      c->hide_pid      = atoi(v) != 0;
		else if (!strcmp(line, "hide_gpu"))      c->hide_gpu      = atoi(v) != 0;
		else if (!strcmp(line, "oppo_backdoor")) c->oppo_backdoor = atoi(v) != 0;
		else if (!strcmp(line, "force_load"))    c->force_load    = atoi(v) != 0;
		else if (!strcmp(line, "gyro"))          c->gyro          = atoi(v) != 0;
		else if (!strcmp(line, "paras"))         c->paras         = atoi(v);
		else if (!strcmp(line, "transport"))     c->transport     = atoi(v);
		else if (!strcmp(line, "touch"))         c->touch         = atoi(v) != 0;
		else if (!strcmp(line, "touch_mode"))    c->touch_mode    = atoi(v) != 0;
		else if (!strcmp(line, "use_vivo"))      c->use_vivo      = atoi(v) ? 1 : 0;
		}
	fclose(f);
}

static void save_cfg(const struct cfg *c)
{
	const char *path = cfg_path();
	FILE *f;

	if (!path)
		return;
	f = fopen(path, "w");

	if (!f) {
		k_err("写 %s 失败: %s", path, strerror(errno));
		return;
	}
	fprintf(f, "hide_driver=%d\n",   c->hide_driver);
	fprintf(f, "hide_pid=%d\n",      c->hide_pid);
	fprintf(f, "hide_gpu=%d\n",      c->hide_gpu);
	fprintf(f, "oppo_backdoor=%d\n", c->oppo_backdoor);
	fprintf(f, "force_load=%d\n",    c->force_load);
	fprintf(f, "gyro=%d\n",          c->gyro);
	fprintf(f, "paras=%d\n",         c->paras);
	fprintf(f, "transport=%d\n",     c->transport);
	fprintf(f, "touch=%d\n",         c->touch);
	fprintf(f, "touch_mode=%d\n",    c->touch_mode);
	fprintf(f, "use_vivo=%d\n",      c->use_vivo);
	fclose(f);
	putchar('\n');
	fflush(stdout);
}

static int run(char *const argv[])
{
	pid_t pid;
	int st;

	pid = fork();
	if (pid < 0) {
		k_err("fork 失败: %s", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	if (waitpid(pid, &st, 0) < 0)
		return -1;
	if (!WIFEXITED(st))
		return -1;
	return WEXITSTATUS(st);
}

static int module_loaded(void)
{
	FILE *p;
	char line[256];
	int found = 0;
	size_t n = strlen(MOD_NAME);

	if (access("/sys/module/" MOD_NAME, F_OK) == 0)
		return 1;

	p = fopen("/proc/modules", "r");
	if (!p)
		return 0;
	while (fgets(line, (int)sizeof(line), p)) {
		if (!strncmp(line, MOD_NAME, n) &&
		    (line[n] == ' ' || line[n] == '\t' || line[n] == '\n')) {
			found = 1;
			break;
		}
	}
	fclose(p);
	return found;
}

/*
 * 模块隐藏后 /proc/modules 和 /sys/module 都看不到它，只查可见列表会把
 * “已经刷入过”误判成“没刷过”，第二次 init_module 就会再装一份同名内核
 * 模块，重复 hook 后直接重启。
 *
 * 两条不依赖可见性的探活路径：
 *  1. transport=1 的 ioctl 通道还挂在系统中，用保留 fd 调一次探活 ioctl 即可；
 *  2. 否则借模块自带的 rmmod 兜底：传无效 flags 调 delete_module，它会在
 *     校验 flags 前把 module 链表临时挂回去，随后内核返回 EINVAL，模块不会
 *     被卸载。新模块在探活窗口结束后会自动重新隐藏；没装驱动时这个调用
 *     只有 EINVAL，没有副作用。
 */
static int probe_hook_channel(void)
{
	long r = (long)ioctl((int)QM_RT_FD_PROBE, 0UL, 0UL);

	return r == (long)QM_CHAN_PROBE_OK || r == (long)QM_HOOK_PROBE_OLD;
}

static int module_present(void);

/*
 * 启动器刷入前快速检查：
 *   0 = 驱动通道可用且协议版本匹配（重启后被开机脚本加载，可直接用）
 *   2 = 已加载但通道不可用 / 不支持新协议（旧驱动或 transport=2）
 *   1 = 确认没有已加载的驱动
 */
static int check_driver_state(void)
{
	struct qm_rt_hdr h;
	long r;

	if (!probe_hook_channel()) {
		/*
		 * 隐藏模块（尤其 transport=2 没有 ioctl 通道时）不存在可见
		 * /proc/modules 条目；此时如果误判成“没装”，后面会再加载一份
		 * 同名模块，重复 hook 会直接重启。让探活兜底在这里也生效。
		 */
		if (module_present())
			return 2;
		return 1;
	}
	memset(&h, 0, sizeof(h));
	r = (long)ioctl((int)(QM_RT_FD_BASE + (QM_OP_CHAN_INFO & 0xFFu)),
			(unsigned long)&h, 0UL);
	return r == (long)QM_CHAN_INFO_MAGIC ? 0 : 2;
}

static int load_driver_image(int use_vivo, unsigned char **image,
			     size_t *image_len)
{
	unsigned char *new_image = NULL;
	size_t new_len = 0;
	int prc;

	QM_payload_set_family(use_vivo ? "vivo" : "");
	prc = QM_payload_get_image(&new_image, &new_len);
	if (prc != WPE_OK) {
		free(new_image);
		return prc;
	}
	if (*image) {
		memset(*image, 0, *image_len);
		free(*image);
	}
	*image = new_image;
	*image_len = new_len;
	return 0;
}

static void probe_hidden_module(void)
{
#ifdef SYS_delete_module
	long r = syscall(SYS_delete_module, MOD_NAME, 0xFFFFFFFFu);

	(void)r;
#endif
}

static int wait_module_loaded(int timeout_ms)
{
	int loops = (timeout_ms + 9) / 10;

	while (loops-- > 0) {
		if (module_loaded())
			return 1;
		usleep(10000);
	}
	return 0;
}

static int unload_module(int *errp)
{
#ifdef SYS_delete_module
	long r;

	errno = 0;
	r = syscall(SYS_delete_module, MOD_NAME, O_NONBLOCK);
	if (r == 0) {
		if (errp)
			*errp = 0;
		return 0;
	}
	if (errp)
		*errp = errno;
	return -1;
#else
	char *rm[] = { "rmmod", MOD_NAME, NULL };
	int rc = run(rm);

	if (errp)
		*errp = (rc == 0) ? 0 : EIO;
	return (rc == 0) ? 0 : -1;
#endif
}

static int module_present(void)
{
	int i;

	if (module_loaded())
		return 1;
	if (probe_hook_channel())
		return 1;
	for (i = 0; i < 3; i++) {
		probe_hidden_module();
		if (wait_module_loaded(120))
			return 1;
	}
	return 0;
}

static void dump_dmesg(void)
{
	char *argv[] = { "sh", "-c",
		"dmesg | grep -E 'QM|gyro|wrpbp|clonebp|ace|kgsl|version magic|invalid module|Unknown symbol|BUG:|Unable to handle' | tail -24",
		NULL };

	printf(TAG " " K_DIM "内核日志:" K_RST "\n");
	run(argv);
}

int main(int argc, char **argv)
{
	unsigned char *image = NULL;
	size_t image_len = 0;
	struct cfg c;
	char line[64];

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--check"))
			return check_driver_state();
	}

	banner(argc, argv);

	if (getuid() != 0) {
		char self[512];
		char cmd[2048];
		ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);

		if (n <= 0) {
			k_err("取自身路径失败, 请用 su 执行");
			return 1;
		}
		self[n] = 0;
		snprintf(cmd, sizeof(cmd), "%s", self);
		/* su 重执行时必须把 --auth <blob> 一起带过去 */
		for (int i = 1; i < argc; i++)
			append_quoted_arg(cmd, sizeof(cmd), argv[i]);
		k_warn("需要 root, 尝试 su");
		execlp("su", "su", "-c", cmd, (char *)NULL);
		k_err("su 不可用");
		return 1;
	}

	cfg_defaults(&c);

	const char *cfgPath = cfg_path();
	int have_cfg = (cfgPath && access(cfgPath, R_OK) == 0);
	struct cfg old;
	int auto_vivo = brand_is_vivo() && vivo_payload_exact();
	int use_vivo = auto_vivo;

	if (have_cfg) {
		cfg_defaults(&old);
		load_cfg(&old);
		if (old.use_vivo >= 0) {
			const char *old_family = old.use_vivo ? "vivo" : "";

			/*
			 * 旧 QM.cfg 可能来自旧刷入器的默认项。只要该家族在
			 * 当前内核补丁号上有精确模块才沿用；否则自动纠正，
			 * 防止旧配置继续把 6.1.155 通用模块塞进 6.1.145。
			 */
			if (QM_payload_has_exact(old_family)) {
				if (old.use_vivo != auto_vivo)
					k_warn("旧配置驱动家族(%s)与自动选择(%s)不同, 沿用旧配置",
					       old.use_vivo ? "VIVO/iQOO" : "通用",
					       auto_vivo ? "VIVO/iQOO" : "通用");
				use_vivo = old.use_vivo;
			} else {
				k_warn("旧配置驱动家族(%s)在当前内核没有精确模块, 已改用自动选择(%s)",
				       old.use_vivo ? "VIVO/iQOO" : "通用",
				       auto_vivo ? "VIVO/iQOO" : "通用");
			}
		}
	}

	/*
	 * 刷入器完全本地化：只使用内嵌载荷，解到内存后直接 init_module。
	 * 必须先定 family：读上次配置/开机早加载如果不带 family，会在 vivo
	 * 6.1.145 上选中 6.1.155 通用模块，而不是 vivo 专用模块。
	 */
	if (load_driver_image(use_vivo, &image, &image_len) != 0) {
		k_err("当前内核没有精确匹配的驱动载荷, 已拒绝跨版本加载");
		return 1;
	}
	k_info("目标: 内嵌驱动（内存加载，%zu 字节，不落盘）", image_len);

	if (have_cfg) {
		printf(K_GRY "上次配置: 驱动隐藏 %s · pid隐藏 %s · GPU隐藏 %s · 陀螺仪 %s · 通讯 %s · 驱动 %s" K_RST "\n",
		      old.hide_driver ? "开" : "关", old.hide_pid ? "开" : "关",
		      old.hide_gpu ? "开" : "关", old.gyro ? "开" : "关",
		      kParasArg[(old.paras >= 0 && old.paras < PARAS_CNT) ? old.paras : 0],
		      use_vivo ? "VIVO/iQOO" : "通用");
		if (!old.gyro)
			k_warn("上次陀螺仪控制是关闭的; 关掉它自瞄就没有改写通道了");
		printf(TAG " " K_YEL "使用上次配置" K_RST " " K_DIM "[1-是/2-否]：" K_RST);
		fflush(stdout);
		if (read_line(line, sizeof(line)) == 0 && line[0] != '2') {
			c = old;
			c.use_vivo = use_vivo;
			if (!c.gyro) {
				k_warn("陀螺仪控制当前是 [关] —— 自瞄不会有任何效果");
				c.gyro = ask01("陀螺仪控制", 1);
			}
			goto do_load;
		}
	}

	section(">>>驱动加载<<<");
	printf(TAG " " K_YEL "是否使用 VIVO/iQOO 专用驱动" K_RST " " K_DIM "[1-是/2-否] 默认:%d：" K_RST,
	       use_vivo ? 1 : 2);
	fflush(stdout);
	{
		int want_vivo = use_vivo;

		if (read_line(line, sizeof(line)) == 0 && line[0])
			want_vivo = atoi(line) == 1;
		if (want_vivo != use_vivo) {
			const char *want_family = want_vivo ? "vivo" : "";

			if (!QM_payload_has_exact(want_family)) {
				k_warn("当前内核没有精确匹配的 %s 模块, 保留当前选择",
				       want_vivo ? "VIVO/iQOO" : "通用");
			} else if (load_driver_image(want_vivo, &image, &image_len) == 0) {
				use_vivo = want_vivo;
			} else {
				QM_payload_set_family(use_vivo ? "vivo" : "");
				k_warn("专用驱动切换失败, 保留当前驱动");
			}
		}
		c.use_vivo = use_vivo;
		k_dim(use_vivo ? "将刷入 VIVO/iQOO 专用驱动" : "将刷入通用驱动");
	}

	{
		int cur = (c.transport == 2) ? 1 : 0;
		int i, v;

		section(">>>通讯方式<<<");
		for (i = 0; i < 2; i++)
			printf("%s(%d)%s", kTransportName[i], i, i ? "" : " ");
		printf("\n");
		printf(TAG " " K_YEL "选择通讯方式" K_RST " " K_DIM "[0-1] 默认:%d：" K_RST, cur);
		fflush(stdout);
		if (read_line(line, sizeof(line)) == 0 && line[0]) {
			v = atoi(line);
			if (v >= 0 && v <= 1)
				c.transport = v + 1;
			else
				c.transport = cur + 1;
		} else {
			c.transport = cur + 1;
		}
		if (c.transport == 2)
			k_dim("共享页通道：进程名需为 QM，请求页 0x2025827000");
	}

	choose_comm(&c);
    c.force_load    = ask01("强制加载", 1);
	section(">>>反检测配置<<<");
	c.hide_driver   = ask01("驱动隐藏", 1);
	{
		const int oppo = brand_is_oppo();

		if (!oppo)
			k_dim("非 ColorOS 机型, 默认不碰ColorOS-ACE节点");
		c.oppo_backdoor = ask01("杀死ColorOS后门", oppo ? 1 : 0);
	}

	section(">>>游戏检测功能<<<");
	c.gyro     = ask01("陀螺仪控制", 1);

	section(">>>触摸注入<<<");
	c.touch = ask01("开启触摸注入", 1);
	if (c.touch) {
		printf("%s(0) %s(1)\n",
		       "接管真实触摸设备", "新建虚拟触控设备");
		printf(TAG " " K_YEL "触摸方式" K_RST " " K_DIM "[0-1] 默认:0：" K_RST);
		fflush(stdout);
		if (read_line(line, sizeof(line)) == 0 && line[0]) {
			int v = atoi(line);

			c.touch_mode = (v == 1) ? 1 : 0;
		} else {
			c.touch_mode = 0;
		}
		if (c.touch_mode == 0)
			k_dim("接管：hook 真实触摸设备读取，替换事件");
		else
			k_dim("新建：自建虚拟触控设备上报");
	}

	c.hide_pid = ask01("进程隐藏", 1);
	c.hide_gpu = ask01("GPU隐藏", 1);

	save_cfg(&c);

do_load:
	if (module_present()) {
		k_warn("检测到 %s 已刷入过", MOD_NAME);
		if (!ask_yn("要卸载后重装吗", 1)) {
			k_info("保留现有模块, 本次不卸载也不重复加载");
			return 0;
		}

		{
			int uerr = 0;
			int i, tries = 0;

			printf("\n");
			for (;;) {
				if (unload_module(&uerr) == 0)
					break;
				if (!module_present()) {
					k_info("旧模块已经不在内核里, 继续刷入");
					break;
				}
				/*
				 * 驱动会优先取消尚未执行的 task_work；已经进入
				 * 处理函数的请求还要等它自己跑完。
				 * 每 100ms 重试一次，最多等 3 秒。
				 */
				if (tries++ >= 30) {
					k_err("卸载失败 (%s)", uerr ? strerror(uerr)
							     : "rmmod 失败");
					k_err("驱动仍有在途请求未结束, 已中止");
					k_err("请关闭占用驱动的程序后重试, 或重启手机再刷入");
					return 1;
				}
				usleep(100000);
			}
			for (i = 0; i < 30 && module_loaded(); i++)
				usleep(100000);
			if (module_present()) {
				k_err("%s 仍在内核里, 旧模块可能没卸干净", MOD_NAME);
				k_err("继续加载会重复安装驱动并导致重启, 已中止");
				return 1;
			}
		}
	}

	{
		char params[1024];
		int n;

		/*
		 * 必须显式传这两项：
		 *   init_level   默认 0 → 只做符号解析，通道/子系统全不启动；
		 *   chan_install 默认 0 → 一个 hook 都不装。
		 * 两条合起来就是“模块加载成功但用户态永远连不上”。
		 *
		 * 当前模块没有 gyro 模块参数（陀螺仪由 ks_gyro_init 在 init 时自动注册），
		 * 传入 gyro= 会被内核判为 Unknown parameter 导致加载失败。
		 * 这里列出的参数名必须都在各 .ko 的 .modinfo 里，CI 有检查。
		 */
		n = snprintf(params, sizeof(params),
			     "hide_driver=%d hide_pid=%d hide_gpu=%d oppo_backdoor=%d "
			     "force_load=%d paras=%s transport=%d touch=%d "
			     "touch_mode=%d init_level=3 chan_install=1",
			     c.hide_driver, c.hide_pid, c.hide_gpu, c.oppo_backdoor,
			     c.force_load,
			     kParasArg[(c.paras >= 0 && c.paras < PARAS_CNT) ? c.paras : 0],
			     c.transport ? c.transport : 1,
			     c.touch ? 1 : 0,
			     c.touch ? (c.touch_mode ? 1 : 0) : 0);
		if (n < 0 || (size_t)n >= sizeof(params)) {
			k_err("模块参数过长");
			return 1;
		}

		/* 直接把内存里的模块镜像交给内核，不经过 insmod，也不写 .ko */
		if (syscall(SYS_init_module, image, (unsigned long)image_len, params) != 0) {
			int err = errno;

			k_err("刷入失败: init_module: %s (errno=%d)", strerror(err), err);
			dump_dmesg();
			return 1;
		}

		memset(image, 0, image_len);
		free(image);
		image = NULL;
		image_len = 0;
	}

	{
		int i;
		const char *msg = (c.paras != 0)
			? "QM驱动寄生操作ok (驱动已加载)"
			: "QM驱动载入操作ok (驱动已加载)";

		for (i = 0; i < 5; i++)
			k_ok("%s", msg);
	}
	sleep(1);

	return 0;
}
