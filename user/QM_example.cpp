/*
 * QM_example.cpp — QM.ko 用户态全功能对接示例
 *
 * 目标：一个可以直接编译运行的完整例子，覆盖 QM.ko 暴露的全部 OP_*
 * 以及 user/QM-对接头文件.h 里的大部分客户端能力：
 *   - ioctl 伪 fd 通道（默认）与 paras=uring 通道
 *   - bind / 内存读写 / 批量读写 / 模块基址
 *   - ACE、隐藏、模块隐藏、kgsl、diag、stats、channel info
 *   - 共享内存、pagehook、clonebp、UXN、PT、ETM、GHOST、VINPUT、IPIBP
 *   - 触控、陀螺仪、UDP 抓包
 *   - 共享页通道（QM_chan_shared.h，需要 insmod 时 transport=2）
 *
 * 设计原则：
 *   1) 每条命令都直接调用对应内核接口，便于逐段复制到自己的工程。
 *   2) demo/selftest 只操作本进程自己的内存页，并在结束时清理。
 *   3) 会留下全局状态的命令（隐藏、ACE、UDP、触控等）都有对应的撤销命令。
 *   4) 不同时把 c_QM 对象跨进程保存；本程序每次启动都是独立会话。
 *
 * 编译（Android arm64 推荐 NDK，Linux 主机可用 aarch64-linux-gnu-g++）：
 *   clang++ -std=c++17 -O2 -pthread -o QM_example QM_example.cpp
 *   aarch64-linux-gnu-g++ -std=c++17 -O2 -pthread -static -o QM_example QM_example.cpp
 *
 * 需要 root（或 CAP_SYS_ADMIN）。先把模块 insmod QM.ko，再跑：
 *   ./QM_example --help
 *   ./QM_example selftest
 *   ./QM_example --pid 1234 read 0x7f0000000000 64
 */

#include "QM-对接头文件.h"

#include <sys/mman.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#include "QM_chan_shared.h"

#include <cctype>
#include <cerrno>
#include <cinttypes>
#include <climits>
#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits.h>
#include <string>
#include <vector>
#include <unistd.h>
#include <fcntl.h>

/* =========================================================================
 * 0. 头文件未封装的 OP 补充封装
 *
 * 现有的 QM-对接头文件.h 已按内核 ABI 修复：
 *   - ks_gyro_state 与 kernel/ks_abi.h 一致（32 字节）；
 *   - ipibp_stat 去掉错误的 packed，64 位下为 336 字节；
 *   - CLONEBP_MAX_POINTS 改为 16；
 *   - ksgyro_setup()/ksgyro_motion() 可取得内核内层 result；
 *   - ghost_reserve() 可通过 base_out 取得完整 base。
 *
 * 头文件仍未封装的 OP，本示例直接用 c_QM::call() 调用：
 *   - OP_STATS
 *   - OP_CLONEBP_SET_RECORD
 * ========================================================================= */

static const size_t QM_MAX_IO_SIZE = 1024 * 1024;

/* 全局目标 pid：--pid 指定，缺省是当前进程。 */
static pid_t g_target = -1;

/* 内存读写自检用的变量，放在 .data 里地址稳定。 */
struct memory_demo {
	volatile uint64_t qword;
	volatile uint64_t qword2;
	volatile uint32_t dword;
	volatile uint8_t  bytes[8];
};
static memory_demo g_mem = {
	0x1111222233334444ULL,
	0x5555666677778888ULL,
	0x99aabbccU,
	{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 }
};

/* =========================================================================
 * 1. 通用小工具
 * ========================================================================= */

static void fail_errno(const char *what)
{
	const int e = errno ? errno : EIO;

	fprintf(stderr, "[-] %s: %s (errno=%d)\n", what, strerror(e), e);
}

static bool check_ret(const char *what, long ret)
{
	if (ret < 0) {
		fail_errno(what);
		return false;
	}
	if (ret == 0)
		printf("[+] %-28s ok\n", what);
	else
		printf("[+] %-28s -> %ld\n", what, ret);
	return true;
}

static bool parse_u64(const char *s, uint64_t &out)
{
	char *end = nullptr;
	unsigned long long v;

	if (!s || !*s || *s == '-')
		return false;
	errno = 0;
	v = strtoull(s, &end, 0);
	if (errno || end == s || (end && *end))
		return false;
	out = (uint64_t)v;
	return true;
}

static bool parse_i64(const char *s, int64_t &out)
{
	char *end = nullptr;
	long long v;

	if (!s || !*s)
		return false;
	errno = 0;
	v = strtoll(s, &end, 0);
	if (errno || end == s || (end && *end))
		return false;
	out = (int64_t)v;
	return true;
}

static bool parse_i32(const char *s, int32_t &out)
{
	int64_t v;

	if (!parse_i64(s, v) || v < INT32_MIN || v > INT32_MAX)
		return false;
	out = (int32_t)v;
	return true;
}

static bool parse_pid(const char *s, pid_t &out)
{
	int64_t v;

	if (!parse_i64(s, v) || v <= 1 || v > INT32_MAX)
		return false;
	out = (pid_t)v;
	return true;
}

static bool parse_f32(const char *s, float &out)
{
	char *end = nullptr;
	float v;

	if (!s || !*s)
		return false;
	errno = 0;
	v = strtof(s, &end);
	if (errno || end == s || (end && *end))
		return false;
	out = v;
	return true;
}

static bool hex_digit(char c, uint8_t &out)
{
	if (c >= '0' && c <= '9') { out = (uint8_t)(c - '0'); return true; }
	if (c >= 'a' && c <= 'f') { out = (uint8_t)(c - 'a' + 10); return true; }
	if (c >= 'A' && c <= 'F') { out = (uint8_t)(c - 'A' + 10); return true; }
	return false;
}

/* 解析连续十六进制串，允许 0x 前缀，不接受空格/冒号。 */
static bool parse_hex(const char *s, std::vector<uint8_t> &out)
{
	std::string t;
	size_t i;

	if (!s)
		return false;
	t = s;
	if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X'))
		t = t.substr(2);
	if (t.empty() || (t.size() & 1u))
		return false;
	out.clear();
	out.reserve(t.size() / 2);
	for (i = 0; i < t.size(); i += 2) {
		uint8_t hi, lo;

		if (!hex_digit(t[i], hi) || !hex_digit(t[i + 1], lo))
			return false;
		out.push_back((uint8_t)((hi << 4) | lo));
	}
	return true;
}

static void hexdump(const char *prefix, uint64_t addr, const uint8_t *data, size_t n)
{
	size_t i, j;

	for (i = 0; i < n; i += 16) {
		size_t chunk = n - i < 16 ? n - i : 16;

		printf("%s%016" PRIx64 "  ", prefix ? prefix : "", addr + i);
		for (j = 0; j < 16; j++)
			printf(j < chunk ? "%02x " : "   ", data[i + j]);
		printf("\n");
	}
}

static bool split_addr_spec(const char *s, uint64_t &addr, std::string &rest)
{
	const char *colon = s ? strchr(s, ':') : nullptr;

	if (!colon)
		return false;
	rest.assign(colon + 1);
	return parse_u64(std::string(s, (size_t)(colon - s)).c_str(), addr);
}

static bool read_small_file(const char *path, char *buf, size_t n)
{
	int fd;
	ssize_t r;

	if (!path || !buf || n < 2)
		return false;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	r = read(fd, buf, n - 1);
	close(fd);
	if (r <= 0)
		return false;
	buf[r] = '\0';
	while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r' ||
			 buf[r - 1] == ' ' || buf[r - 1] == '\t'))
		buf[--r] = '\0';
	return r > 0;
}

static bool read_param(const char *name, char *buf, size_t n)
{
	char path[160];

	snprintf(path, sizeof(path), "/sys/module/QM/parameters/%s", name);
	return read_small_file(path, buf, n);
}

static bool read_param_int(const char *name, int &out)
{
	char buf[64];
	char *end = nullptr;
	long v;

	if (!read_param(name, buf, sizeof(buf)))
		return false;
	errno = 0;
	v = strtol(buf, &end, 0);
	if (errno || end == buf || (end && *end))
		return false;
	out = (int)v;
	return true;
}

static void show_module_params(void)
{
	static const char *const names[] = {
		"transport", "init_level", "touch", "touch_mode", "paras",
		"chan_engine", "hook_engine", "modhide", "hide_driver",
		"hide_pid", "hide_gpu", "hide_enable", "hide_mode",
		"chan_comm", "chan_page_va"
	};
	int shown = 0;

	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
		char buf[160];

		if (read_param(names[i], buf, sizeof(buf))) {
			printf("    %-16s = %s\n", names[i], buf);
			shown++;
		}
	}
	if (!shown)
		printf("    (读不到 /sys/module/QM/parameters；模块可能已隐藏或未加载)\n");
}

static std::string self_exe_name(void)
{
	char buf[PATH_MAX];
	ssize_t n;
	const char *slash;

	n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
	if (n <= 0)
		return std::string();
	buf[n] = '\0';
	slash = strrchr(buf, '/');
	return std::string(slash ? slash + 1 : buf);
}

/* =========================================================================
 * 2. 头文件未封装的 OP 补充封装
 * ========================================================================= */

static int qm_get_stats(c_QM &qm, QM_MAP_STATS *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	return (int)qm.call(OP_STATS, (uintptr_t)out);
}

static int qm_clonebp_set_record(c_QM &qm, uint32_t pid, uint32_t index,
				 const CLONEBP_POINT_CONFIG &point)
{
	CLONEBP_SET_RECORD_REQUEST req;

	memset(&req, 0, sizeof(req));
	req.pid = pid;
	req.point_index = index;
	req.point = point;
	return (int)qm.call(OP_CLONEBP_SET_RECORD, (uintptr_t)&req);
}

/*
 * OP_GHOST_RESERVE 的内核返回值是 (int)base，可能被截断；完整 base 由
 * c_QM::ghost_reserve(..., &base) 的输出参数带回。这里把“有没有预留成功”
 * 统一成 base 是否非 0，失败时沿用驱动设置的 errno。
 */
static int qm_ghost_reserve(c_QM &qm, uint64_t size, uint64_t near,
			    uint64_t *base)
{
	uint64_t req_base = 0;
	int saved;

	errno = 0;
	(void)qm.ghost_reserve((int32_t)g_target, size, near, &req_base);
	saved = errno;
	if (req_base) {
		if (base)
			*base = req_base;
		return 0;
	}
	if (!saved)
		saved = ENOENT;
	errno = saved;
	return -1;
}

static size_t page_size(void)
{
	long ps = sysconf(_SC_PAGESIZE);

	if (ps <= 0)
		ps = 4096;
	return (size_t)ps;
}

static void *alloc_test_page(void)
{
	void *p = mmap(nullptr, page_size(), PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		return nullptr;
	memset(p, 0x41, page_size());
	return p;
}

/* =========================================================================
 * 3. 输出格式化
 * ========================================================================= */

static void print_ipibp(const ipibp_stat &st)
{
	bool found = false;

	printf("    ipibp: cnt=%u online=%u\n", st.cnt, st.online);
	for (uint32_t i = 0; i < IPIBP_MAX_POINTS; ++i) {
		if (!st.hits[i] && !st.pc[i] && !st.enable[i])
			continue;
		printf("      slot[%u] enable=%u hits=%" PRIu64 " pc=0x%" PRIx64 "\n",
		       i, st.enable[i], st.hits[i], st.pc[i]);
		found = true;
	}
	if (!found)
		printf("      (无已配置的槽位)\n");
}

static void print_ace(const ACE_STAT &st)
{
	printf("    ace: tgid=%u features=0x%x\n", st.tgid, st.features);
	printf("         maps=%" PRIu64 " mods=%" PRIu64 " ksym=%" PRIu64
	       " tracer=%" PRIu64 " fs=%" PRIu64 "\n",
	       st.maps_drop, st.mod_drop, st.ksym_drop,
	       st.tracerp_hide, st.fs_drop);
	printf("         comm=%" PRIu64 " port=%" PRIu64 " prop=%" PRIu64
	       " fd=%" PRIu64 " smaps=%" PRIu64 "\n",
	       st.comm_drop, st.port_drop, st.prop_hit,
	       st.fd_drop, st.smaps_drop);
}

static void print_gyro(const ks_gyro_state &st)
{
	float fx = 0, fy = 0;

	memcpy(&fx, &st.raw_x_bits, sizeof(fx));
	memcpy(&fy, &st.raw_y_bits, sizeof(fy));
	printf("    gyro: registered=%u motion_enabled=%u api=%u offset=0x%x\n",
	       st.registered, st.motion_enabled, st.sensor_api,
	       st.convert_offset);
	printf("          captured=%" PRIu64 " raw_x=%g (0x%08x) raw_y=%g (0x%08x)\n",
	       st.captured_events, fx, st.raw_x_bits, fy, st.raw_y_bits);
}

static void print_touch(const touch_status &st)
{
	printf("    touch: installed=%u last_reject=%u patched_uid=%u\n",
	       st.installed, st.last_reject_reason, st.patched_uid);
	printf("           reject: uid=%" PRIu64 " name=%" PRIu64
	       " path=%" PRIu64 " caps=%" PRIu64 "\n",
	       st.reject_uid_count, st.reject_name_count,
	       st.reject_path_count, st.reject_caps_count);
	printf("           path='%s' comm='%s'\n",
	       st.patched_path, st.patched_comm);
	printf("           abs_x=[%d,%d] abs_y=[%d,%d]"
	       " mt_slot=%u tracking_id=%u btn_touch=%u\n",
	       st.abs_x_min, st.abs_x_max, st.abs_y_min, st.abs_y_max,
	       st.has_mt_slot, st.has_mt_tracking_id, st.has_btn_touch);
}

static void print_pagehook(const PAGEHOOK_STAT &st)
{
	printf("    pagehook: page_cnt=%u used=%u ifault=%" PRIu64
	       " dfault=%" PRIu64 " switch=%" PRIu64 " view_orig=%" PRIu64 "\n",
	       st.page_cnt, st.page_cnt_used, st.ifault, st.dfault,
	       st.switch_cnt, st.view_orig);
	for (uint32_t i = 0; i < st.page_cnt_used && i < PAGEHOOK_STAT_MAX_PAGES; ++i) {
		printf("      va=0x%" PRIx64 " state=%u ifault=%" PRIu64
		       " dfault=%" PRIu64 "\n",
		       st.pages[i].va, st.pages[i].state,
		       st.pages[i].ifault, st.pages[i].dfault);
	}
}

static void print_clonebp_cfg(const CLONEBP_CONFIG &cfg)
{
	printf("    clonebp: active=%u shadow_pages=%u\n",
	       cfg.active_count, cfg.shadow_pages);
	printf("             ifault_i=%" PRIu64 " ifault_d=%" PRIu64
	       " brk=%" PRIu64 " tlb_flush=%" PRIu64
	       " clone_ok=%" PRIu64 " clone_fail=%" PRIu64 "\n",
	       cfg.faults_in_i, cfg.faults_in_d, cfg.brk_hits,
	       cfg.tlb_flushes, cfg.clone_ok, cfg.clone_fail);
}

static void print_pt_slot(const c_QM::pt_stat &st)
{
	printf("      used=%d tgid=%d va=0x%" PRIx64 " len=%" PRIu64
	       " kind=%u hits=%" PRIu64 " last_pc=0x%" PRIx64
	       " last_x0=0x%" PRIx64 "\n",
	       st.used, st.tgid, st.va, st.len, st.kind, st.hits,
	       st.last_pc, st.last_x0);
}

static void print_etm(const struct c_QM::etm_stat &st)
{
	printf("    etm: active=%d cpu=%d start=0x%" PRIx64 " stop=0x%" PRIx64 "\n",
	       st.active, st.cpu, st.start, st.stop);
	printf("         trace_size=%" PRIu64 " last_write=%" PRIu64
	       " last_pc=0x%" PRIx64 " status=%d\n",
	       st.trace_size, st.last_write, st.last_pc, st.status);
}

static void print_paras(const PARAS_STATE &st)
{
	printf("    paras: host=%d (%s) hooks=%d reqs=%" PRIu64 " bad=%" PRIu64 "\n",
	       st.host, st.host_name, st.hooks, st.reqs, st.bad);
}

static void print_map_stats(const QM_MAP_STATS &st)
{
	printf("    maps: reads=%" PRIu64 " hits=%" PRIu64 " misses=%" PRIu64
	       " evicts=%" PRIu64 " cached=%" PRIu64
	       " tr_hits=%" PRIu64 " tr_misses=%" PRIu64 "\n",
	       st.reads, st.hits, st.misses, st.evicts, st.cached,
	       st.tr_hits, st.tr_misses);
}

/* =========================================================================
 * 4. 功能演示（只操作本进程自己的页，退出前清理）
 * ========================================================================= */

static bool demo_memory(c_QM &qm);
static bool demo_sharemem(c_QM &qm);
static bool demo_pagehook(c_QM &qm);
static bool demo_clonebp(c_QM &qm);
static bool demo_uxn(c_QM &qm);
static bool demo_pt(c_QM &qm);
static bool demo_ghost(c_QM &qm);


/* =========================================================================
 * 5. 通用状态查询（info / selftest 共用）
 * ========================================================================= */

static void query_all(c_QM &qm)
{
	long ci;
	int ret;
	char diag[QM_DIAG_MAX];

	printf("\n== 基础查询 ==\n");
	errno = 0;
	ci = qm.channel_info();
	if (ci == (long)QM_CHAN_INFO_MAGIC)
		printf("[+] channel_info = 0x%lx (QM_CHAN_INFO_MAGIC)\n", ci);
	else if (ci < 0)
		fail_errno("channel_info");
	else
		printf("[?] channel_info = 0x%lx\n", ci);

	ret = qm.module_state();
	if (ret < 0)
		fail_errno("module_state");
	else
		printf("[+] module_state = %d (%s)\n", ret,
		       ret == QM_MODHIDE_OFF ? "OFF" :
		       ret == QM_MODHIDE_LIST ? "LIST" :
		       ret == QM_MODHIDE_FULL ? "FULL" : "?");

	memset(diag, 0, sizeof(diag));
	ret = qm.diag_text(diag, sizeof(diag));
	if (ret < 0)
		fail_errno("diag_text");
	else
		printf("[+] diag_text (%d bytes):\n%s\n", ret, diag);

	printf("[*] module params:\n");
	show_module_params();

	PARAS_STATE ps;
	memset(&ps, 0, sizeof(ps));
	ret = qm.paras_state(&ps);
	if (ret == 0)
		print_paras(ps);
	else
		fail_errno("paras_state");
	printf("    paras_mode=%d paras_kernel_mode=%d\n",
	       qm.paras_mode(), c_QM::paras_kernel_mode());

	QM_MAP_STATS mapst;
	ret = qm_get_stats(qm, &mapst);
	if (ret == 0)
		print_map_stats(mapst);
	else
		fail_errno("OP_STATS");

	touch_status ts;
	memset(&ts, 0, sizeof(ts));
	ret = qm.touch_status(&ts);
	if (ret == 0)
		print_touch(ts);
	else
		fail_errno("touch_status");

	uint32_t features = 0;
	ret = qm.ace_get_features(&features);
	if (ret == 0)
		printf("[+] ace features = 0x%x\n", features);
	else
		fail_errno("ace_get_features");

	ACE_STAT as;
	memset(&as, 0, sizeof(as));
	ret = qm.ace_get_stat(&as);
	if (ret == 0)
		print_ace(as);
	else
		fail_errno("ace_get_stat");

	char pkg[ACE_PKGNAME_MAX];
	memset(pkg, 0, sizeof(pkg));
	ret = qm.ace_get_pkgname((uint32_t)g_target, pkg, sizeof(pkg));
	if (ret == 0)
		printf("[+] ace pkgname(pid=%d) = '%s'\n", g_target, pkg);
	else
		fail_errno("ace_get_pkgname");

	ks_gyro_state gs;
	ret = qm.ksgyro_get(&gs);
	if (ret == 0)
		print_gyro(gs);
	else
		fail_errno("OP_KSGYRO_GET");

	ipibp_stat ipst;
	memset(&ipst, 0, sizeof(ipst));
	ret = qm.ipibp_query(&ipst);
	if (ret == 0)
		print_ipibp(ipst);
	else
		fail_errno("OP_IPIBP query");

	c_QM::pt_stat pts[8];
	memset(pts, 0, sizeof(pts));
	ret = qm.pt_query(pts, 8);
	if (ret >= 0) {
		printf("[+] pt slots = %d\n", ret);
		for (int i = 0; i < ret && i < 8; ++i)
			print_pt_slot(pts[i]);
	} else {
		fail_errno("pt_query");
	}

	struct c_QM::etm_stat etms;
	memset(&etms, 0, sizeof(etms));
	ret = qm.etm_stat(&etms);
	if (ret == 0)
		print_etm(etms);
	else
		fail_errno("etm_stat");

	PAGEHOOK_STAT phs;
	memset(&phs, 0, sizeof(phs));
	ret = qm.page_hook_stat(&phs);
	if (ret == 0)
		print_pagehook(phs);
	else
		fail_errno("pagehook_stat");

	CLONEBP_CONFIG cbp;
	memset(&cbp, 0, sizeof(cbp));
	ret = qm.clonebp_get_config(&cbp);
	if (ret == 0)
		print_clonebp_cfg(cbp);
	else
		fail_errno("clonebp_get_config");

	printf("[+] vinput active slots = %d\n", qm.vinput_active());
	printf("[*] self=%d target=%d bound=%d\n",
	       getpid(), g_target, qm.is_bound());
}

/* =========================================================================
 * 6. 自包含演示
 * ========================================================================= */

static bool demo_memory(c_QM &qm)
{
	uintptr_t base = (uintptr_t)&g_mem;
	uint64_t magic = 0xfeedfacecafebeefULL;

	printf("\n== 内存读写 / 批量 / 缓存 / 快照 ==\n");
	if (g_target != getpid()) {
		fprintf(stderr, "[-] 演示读写的是本进程变量，必须让 --pid 等于自身 pid\n");
		return false;
	}

	if (!qm.set_fast()) {
		fail_errno("set_fast");
		return false;
	}

	if (!qm.write(base + offsetof(memory_demo, qword), &magic, sizeof(magic))) {
		fail_errno("write(uint64_t)");
		return false;
	}
	uint64_t out = 0;
	if (!qm.read(base + offsetof(memory_demo, qword), &out, sizeof(out))) {
		fail_errno("read(uint64_t)");
		return false;
	}
	printf("[+] 单次读写: wrote=0x%016" PRIx64 " read=0x%016" PRIx64 "\n",
	       magic, out);

	/* 头文件里的模板重载 */
	if (!qm.write<uint32_t>(base + offsetof(memory_demo, dword), 0x12345678u)) {
		fail_errno("write<uint32_t>");
		return false;
	}
	uint32_t out32 = qm.read<uint32_t>(base + offsetof(memory_demo, dword));
	printf("[+] 模板读写: dword=0x%08x\n", out32);

	if (!qm.set_safe()) {
		fail_errno("set_safe");
		return false;
	}

	/* 批量读 */
	uintptr_t addrs[2] = {
		base + offsetof(memory_demo, qword),
		base + offsetof(memory_demo, qword2),
	};
	uint64_t b1 = 0, b2 = 0;
	void *bufs[2] = { &b1, &b2 };
	size_t sizes[2] = { sizeof(b1), sizeof(b2) };
	int n = qm.read_batch(addrs, bufs, sizes, 2);
	if (n < 0) {
		fail_errno("read_batch");
		return false;
	}
	printf("[+] read_batch: n=%d b1=0x%016" PRIx64 " b2=0x%016" PRIx64 "\n",
	       n, b1, b2);

	/* 批量写 */
	uint64_t nb1 = 0xaaaabbbbccccddddULL;
	uint64_t nb2 = 0xeeeeffff00001111ULL;
	void *wbufs[2] = { &nb1, &nb2 };
	int w = qm.write_batch(addrs, wbufs, sizes, 2);
	if (w < 0) {
		fail_errno("write_batch");
		return false;
	}
	printf("[+] write_batch: n=%d\n", w);

	/* read_fields：按偏移一次读多个字段 */
	struct {
		uint64_t qword;
		uint32_t dword;
		uint8_t  byte;
	} fields_out;
	memset(&fields_out, 0, sizeof(fields_out));
	c_QM::FieldRef refs[3];
	refs[0].off = offsetof(memory_demo, qword);
	refs[0].size = sizeof(uint64_t);
	refs[0].dst = &fields_out.qword;
	refs[1].off = offsetof(memory_demo, dword);
	refs[1].size = sizeof(uint32_t);
	refs[1].dst = &fields_out.dword;
	refs[2].off = offsetof(memory_demo, bytes);
	refs[2].size = sizeof(uint8_t);
	refs[2].dst = &fields_out.byte;
	int fr = qm.read_fields(base, refs, 3);
	if (fr < 0) {
		fail_errno("read_fields");
		return false;
	}
	printf("[+] read_fields: n=%d qword=0x%016" PRIx64
	       " dword=0x%08x byte=0x%02x\n",
	       fr, fields_out.qword, fields_out.dword, fields_out.byte);

	/* frame_read 缓存：同一帧内第二次读应命中缓存。 */
	qm.frame_reset_stats();
	qm.frame_begin();
	uint64_t fv1 = 0, fv2 = 0;
	bool f1 = qm.frame_read(addrs[0], fv1);
	bool f2 = qm.frame_read(addrs[0], fv2);
	printf("[+] frame_read: first=%d second=%d hits=%d value=0x%016" PRIx64 "\n",
	       f1 ? 1 : 0, f2 ? 1 : 0, qm.frame_hits(), fv2);

	/* 后台快照线程（默认 60Hz，这里 50Hz）。 */
	qm.snap_start(addrs[0], 50);
	usleep(120000);
	bool fresh = qm.snap_fresh();
	uint64_t snap = qm.snap_u64();
	qm.snap_stop();
	printf("[+] snapshot: fresh=%d value=0x%016" PRIx64 "\n",
	       fresh ? 1 : 0, snap);

	return true;
}

static bool demo_sharemem(c_QM &qm)
{
	size_t sz = page_size();
	uintptr_t target_va = 0;
	size_t allocated = 0;
	uintptr_t caller_va;
	unsigned char got[2] = { 0, 0 };

	printf("\n== 共享内存（OP_MEM_ALLOC / OP_MEM_FREE） ==\n");
	if (g_target != getpid()) {
		fprintf(stderr, "[-] 该演示会写本进程映射，必须让 --pid 等于自身 pid\n");
		return false;
	}

	caller_va = qm.share_alloc(sz, PROT_READ | PROT_WRITE,
				    &target_va, &allocated);
	if (!caller_va) {
		fail_errno("share_alloc");
		return false;
	}
	printf("[+] share_alloc: target=0x%" PRIxPTR " caller=0x%" PRIxPTR
	       " allocated=%zu\n",
	       target_va, caller_va, allocated);

	volatile unsigned char *p = (volatile unsigned char *)(uintptr_t)caller_va;
	p[0] = 0x5a;
	p[1] = 0xa5;
	if (!qm.read(target_va, got, sizeof(got))) {
		fail_errno("read(shared target)");
		(void)qm.share_free(target_va);
		return false;
	}
	printf("[+] 共享页内容: caller 写入 5a a5，经 target 读回 %02x %02x\n",
	       got[0], got[1]);

	int fr = qm.share_free(target_va);
	if (fr < 0) {
		fail_errno("share_free");
		return false;
	}
	printf("[+] share_free ok\n");
	return true;
}

static bool demo_pagehook(c_QM &qm)
{
	void *page = alloc_test_page();
	uintptr_t addr;
	const uint8_t patch[4] = { 0xde, 0xad, 0xbe, 0xef };
	bool ok = true;

	printf("\n== pagehook（OP_PAGE_HOOK / OP_HOOK_VIEW / OP_PAGEHOOK_STAT） ==\n");
	if (!page) {
		fail_errno("alloc_test_page");
		return false;
	}
	if (g_target != getpid()) {
		fprintf(stderr, "[-] 该演示用本进程页作目标，必须让 --pid 等于自身 pid\n");
		munmap(page, page_size());
		return false;
	}
	addr = (uintptr_t)page;

	if (qm.page_hook(addr, patch, sizeof(patch)) != 0) {
		fail_errno("page_hook");
		munmap(page, page_size());
		return false;
	}
	printf("[+] page_hook 已安装: va=0x%" PRIxPTR " patch=deadbeef\n", addr);

	volatile unsigned char *vp = (volatile unsigned char *)page;
	printf("[+] 当前读到的影子页前 4 字节: %02x %02x %02x %02x\n",
	       vp[0], vp[1], vp[2], vp[3]);

	if (qm.page_set_view_data(addr) != 0) {
		fail_errno("page_set_view_data");
		(void)qm.page_unhook(addr);
		munmap(page, page_size());
		return false;
	}
	printf("[+] page_set_view_data 后前 4 字节: %02x %02x %02x %02x\n",
	       vp[0], vp[1], vp[2], vp[3]);

	PAGEHOOK_STAT st;
	memset(&st, 0, sizeof(st));
	if (qm.page_hook_stat(&st) == 0)
		print_pagehook(st);
	else {
		fail_errno("pagehook_stat");
		ok = false;
	}

	if (qm.page_unhook(addr) != 0) {
		fail_errno("page_unhook");
		munmap(page, page_size());
		return false;
	}
	printf("[+] page_unhook ok\n");
	munmap(page, page_size());
	return ok;
}

static bool demo_clonebp(c_QM &qm)
{
	void *page;
	CLONEBP_CONFIG cfg;
	CLONEBP_POINT_CONFIG pt;
	CLONEBP_RECORD recs[4];
	uint32_t count = 0;
	bool ok = true;
	uint64_t addr;

	printf("\n== clonebp（克隆页断点） ==\n");
	if (g_target != getpid()) {
		fprintf(stderr, "[-] 该演示用本进程页作目标，必须让 --pid 等于自身 pid\n");
		return false;
	}
	memset(&cfg, 0, sizeof(cfg));
	if (qm.clonebp_get_config(&cfg) != 0) {
		fail_errno("clonebp_get_config");
		return false;
	}
	if (cfg.active_count != 0) {
		printf("[*] 已有 %u 个 clonebp 点，跳过着色演示（避免误删别人的点）\n",
		       cfg.active_count);
		return true;
	}

	page = alloc_test_page();
	if (!page) {
		fail_errno("alloc_test_page");
		return false;
	}
	addr = (uint64_t)(uintptr_t)page;

	memset(&pt, 0, sizeof(pt));
	pt.addr = addr;
	pt.mode = CLONEBP_MODE_LOG;
	pt.flags = 0;

	int n = qm.clonebp_set((uint32_t)g_target, &pt, 1);
	if (n < 0) {
		fail_errno("clonebp_set");
		munmap(page, page_size());
		return false;
	}
	if (n == 0) {
		fprintf(stderr, "[-] clonebp_set 没有安装任何点\n");
		munmap(page, page_size());
		return false;
	}
	printf("[+] clonebp_set: installed=%d, 假设占 slot 0\n", n);

	memset(&cfg, 0, sizeof(cfg));
	if (qm.clonebp_get_config(&cfg) != 0) {
		fail_errno("clonebp_get_config");
		ok = false;
	} else {
		print_clonebp_cfg(cfg);
	}

	memset(recs, 0, sizeof(recs));
	count = 0;
	int gr = qm.clonebp_get_records(0, 0, recs, 4, &count);
	if (gr < 0) {
		fail_errno("clonebp_get_records");
		ok = false;
	} else {
		printf("[+] clonebp_get_records: count=%u\n", count);
		for (uint32_t i = 0; i < count; ++i)
			printf("      rec[%u] trigger_pc=0x%" PRIx64
			       " hit_addr=0x%" PRIx64 " hits=%u\n",
			       i, recs[i].trigger_pc, recs[i].hit_addr,
			       recs[i].hits);
	}

	if (qm.clonebp_clear_records(0) < 0) {
		fail_errno("clonebp_clear_records");
		ok = false;
	}
	if (qm.clonebp_refresh() < 0) {
		fail_errno("clonebp_refresh");
		ok = false;
	}

	/* 演示未在头文件中封装的 OP_CLONEBP_SET_RECORD */
	pt.flags = CLONEBP_F_NO_FLUSH;
	if (qm_clonebp_set_record(qm, (uint32_t)g_target, 0, pt) < 0) {
		fail_errno("clonebp_set_record");
		ok = false;
	}

	if (qm.clonebp_rearm((uint32_t)g_target, 0) < 0) {
		fail_errno("clonebp_rearm");
		ok = false;
	}
	if (qm.clonebp_del((uint32_t)g_target, 0) < 0) {
		fail_errno("clonebp_del");
		ok = false;
	}

	if (qm.clonebp_remove() < 0) {
		fail_errno("clonebp_remove");
		ok = false;
	}
	munmap(page, page_size());
	return ok;
}

static bool demo_uxn(c_QM &qm)
{
	void *page = alloc_test_page();
	uintptr_t addr;
	uint64_t orig = 0;
	uint32_t state = 0;

	printf("\n== UXN（OP_UXN：arm/query/disarm） ==\n");
	if (!page) {
		fail_errno("alloc_test_page");
		return false;
	}
	if (g_target != getpid()) {
		fprintf(stderr, "[-] 该演示用本进程页作目标，必须让 --pid 等于自身 pid\n");
		munmap(page, page_size());
		return false;
	}
	addr = (uintptr_t)page;

	if (qm.uxn((int32_t)g_target, UXN_ACTION_QUERY, addr, &orig, &state) != 0) {
		fail_errno("uxn query");
		munmap(page, page_size());
		return false;
	}
	printf("[+] uxn query(before): state=%u orig_pte=0x%" PRIx64 "\n",
	       state, orig);

	if (qm.uxn_arm((int32_t)g_target, addr, &orig) != 0) {
		fail_errno("uxn_arm");
		munmap(page, page_size());
		return false;
	}
	printf("[+] uxn_arm: orig_pte=0x%" PRIx64 "\n", orig);

	state = 0;
	orig = 0;
	bool ok = true;
	if (qm.uxn((int32_t)g_target, UXN_ACTION_QUERY, addr, &orig, &state) != 0) {
		fail_errno("uxn query(after arm)");
		ok = false;
	} else {
		printf("[+] uxn query(after arm): state=%u\n", state);
	}

	if (qm.uxn_disarm((int32_t)g_target, addr) != 0) {
		fail_errno("uxn_disarm");
		munmap(page, page_size());
		return false;
	}
	printf("[+] uxn_disarm ok\n");
	munmap(page, page_size());
	return ok;
}

static bool demo_pt(c_QM &qm)
{
	void *page = alloc_test_page();
	uintptr_t addr;
	int ret;
	bool ok = true;
	c_QM::pt_stat st[8];

	printf("\n== PT（双页表执行断点） ==\n");
	if (!page) {
		fail_errno("alloc_test_page");
		return false;
	}
	if (g_target != getpid()) {
		fprintf(stderr, "[-] 该演示用本进程页作目标，必须让 --pid 等于自身 pid\n");
		munmap(page, page_size());
		return false;
	}
	addr = (uintptr_t)page;

	errno = 0;
	ret = qm.pt_add((int32_t)g_target, addr, 4, 4 /* QM_PT_X */);
	if (ret < 0) {
		if (errno == EOPNOTSUPP || errno == ENODEV) {
			printf("[*] pt_add 不受支持（需要 QM_FULL_EMU=1），跳过\n");
			munmap(page, page_size());
			return true;
		}
		fail_errno("pt_add");
		munmap(page, page_size());
		return false;
	}
	printf("[+] pt_add ok\n");

	memset(st, 0, sizeof(st));
	uint32_t max = 8;
	/* header 的 pt_query 固定按 QM_PT_MAX=8 写，这里传 8 个槽位。 */
	ret = qm.pt_query(st, (int)max);
	if (ret < 0) {
		fail_errno("pt_query");
		ok = false;
	} else {
		printf("[+] pt_query: count=%d\n", ret);
		for (int i = 0; i < ret && i < 8; ++i)
			print_pt_slot(st[i]);
	}

	if (qm.pt_del((int32_t)g_target, addr) < 0) {
		fail_errno("pt_del");
		munmap(page, page_size());
		return false;
	}
	printf("[+] pt_del ok\n");
	munmap(page, page_size());
	return ok;
}

static bool demo_ghost(c_QM &qm)
{
	size_t sz = page_size();
	uint64_t base = 0;
	uint8_t data[4] = { 0x11, 0x22, 0x33, 0x44 };

	printf("\n== GHOST（影子页迁移） ==\n");
	if (qm_ghost_reserve(qm, sz, 0, &base) != 0) {
		fail_errno("ghost_reserve");
		return false;
	}
	printf("[+] ghost_reserve: base=0x%" PRIx64 " size=%zu\n", base, sz);

	if (qm.ghost_write(base, data, sizeof(data)) != 0) {
		fail_errno("ghost_write");
		(void)qm.ghost_destroy((int32_t)g_target);
		return false;
	}
	printf("[+] ghost_write 4 bytes ok\n");

	struct c_QM::ghost_info gi;
	memset(&gi, 0, sizeof(gi));
	if (qm.ghost_info((int32_t)g_target, &gi) != 0) {
		fail_errno("ghost_info");
		(void)qm.ghost_destroy((int32_t)g_target);
		return false;
	}
	printf("[+] ghost_info: active=%d base=0x%" PRIx64 " size=%" PRIu64
	       " written=%" PRIu64 "\n",
	       gi.active, gi.base, gi.size, gi.written);

	if (qm.ghost_destroy((int32_t)g_target) != 0) {
		fail_errno("ghost_destroy");
		return false;
	}
	printf("[+] ghost_destroy ok\n");
	return true;
}


/* =========================================================================
 * 7. 会话与通用命令
 * ========================================================================= */

static bool ensure_bound(c_QM &qm)
{
	if (qm.is_bound())
		return true;
	if (g_target <= 1) {
		fprintf(stderr, "[-] 无效目标 pid=%d\n", g_target);
		return false;
	}
	if (!qm.initialize(g_target)) {
		const int e = errno;
		fprintf(stderr, "[-] bind pid=%d 失败: %s (errno=%d)\n",
			g_target, strerror(e), e);
		return false;
	}
	printf("[+] bind pid=%d ok\n", g_target);
	return true;
}

static bool optional_pid(int argc, char **argv, int idx, pid_t &out)
{
	if (idx < argc)
		return parse_pid(argv[idx], out);
	out = g_target;
	return true;
}

static int cmd_probe(c_QM &qm)
{
	printf("[*] c_QM::ok()=%d hook_state=%d self=%d target=%d\n",
	       qm.ok() ? 1 : 0, qm.hook_state(), getpid(), g_target);

	errno = 0;
	long ci = qm.channel_info();
	if (ci == (long)QM_CHAN_INFO_MAGIC)
		printf("[+] channel_info = 0x%lx (QM_CHAN_INFO_MAGIC)\n", ci);
	else if (ci < 0)
		fail_errno("channel_info");
	else
		printf("[?] channel_info = 0x%lx\n", ci);

	int ms = qm.module_state();
	if (ms < 0)
		fail_errno("module_state");
	else
		printf("[+] module_state = %d\n", ms);
	return 0;
}

static int cmd_info(c_QM &qm)
{
	query_all(qm);
	return 0;
}

static int cmd_diag(c_QM &qm)
{
	char buf[QM_DIAG_MAX];
	int ret;

	memset(buf, 0, sizeof(buf));
	ret = qm.diag_text(buf, sizeof(buf));
	if (ret < 0) {
		fail_errno("diag_text");
		return 1;
	}
	printf("[+] diag_text (%d bytes):\n%s\n", ret, buf);
	return 0;
}

static int cmd_stats(c_QM &qm)
{
	QM_MAP_STATS st;
	int ret = qm_get_stats(qm, &st);

	if (ret < 0) {
		fail_errno("OP_STATS");
		return 1;
	}
	print_map_stats(st);
	return 0;
}

static int cmd_paras(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr, "用法: paras state | paras call\n");
		return 2;
	}
	if (!strcmp(argv[1], "state")) {
		PARAS_STATE ps;
		int ret;

		memset(&ps, 0, sizeof(ps));
		ret = qm.paras_state(&ps);
		if (ret < 0) {
			fail_errno("paras_state");
			return 1;
		}
		print_paras(ps);
		printf("    paras_mode()=%d (%s) paras_kernel_mode()=%d (%s)\n",
		       qm.paras_mode(),
		       qm.paras_mode() == QM_PARAS_URING ? "URING" : "OFF",
		       c_QM::paras_kernel_mode(),
		       c_QM::paras_kernel_mode() == QM_PARAS_URING ? "URING" : "OFF");
		return 0;
	}
	if (!strcmp(argv[1], "call")) {
		long ret;

		printf("[*] 通过 xfer_paras() 调 OP_CHAN_INFO，当前 mode=%d\n",
		       qm.paras_mode());
		errno = 0;
		ret = qm.xfer_paras(OP_CHAN_INFO, 0);
		if (ret < 0) {
			fail_errno("xfer_paras");
			return 1;
		}
		if (ret == (long)QM_CHAN_INFO_MAGIC)
			printf("[+] xfer_paras 返回 0x%lx (QM_CHAN_INFO_MAGIC)\n", ret);
		else
			printf("[?] xfer_paras 返回 0x%lx\n", ret);
		return 0;
	}
	fprintf(stderr, "未知 paras 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_session(c_QM &qm)
{
	volatile uint64_t local = 0;
	uint64_t val = 0x0123456789abcdefULL;
	uint64_t out = 0;

	if (g_target != getpid()) {
		fprintf(stderr, "[-] session 演示读写栈上变量，--pid 必须等于自身 pid\n");
		return 1;
	}
	if (!ensure_bound(qm))
		return 1;

	if (!qm.write((uintptr_t)&local, &val, sizeof(val))) {
		fail_errno("write");
		return 1;
	}
	if (!qm.read((uintptr_t)&local, &out, sizeof(out))) {
		fail_errno("read");
		return 1;
	}
	printf("[+] bind 后读写自身栈变量: 0x%016" PRIx64 " -> 0x%016" PRIx64 "\n",
	       val, out);

	if (qm.unbind() != 0) {
		fail_errno("unbind");
		return 1;
	}
	printf("[+] unbind ok\n");
	return 0;
}

static int cmd_unbind(c_QM &qm)
{
	return check_ret("unbind", qm.unbind()) ? 0 : 1;
}

static int cmd_mode(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr, "用法: mode fast|safe\n");
		return 2;
	}
	if (!ensure_bound(qm))
		return 1;
	if (!strcmp(argv[1], "fast"))
		return check_ret("set_fast", qm.set_fast()) ? 0 : 1;
	if (!strcmp(argv[1], "safe"))
		return check_ret("set_safe", qm.set_safe()) ? 0 : 1;
	fprintf(stderr, "未知 mode: %s\n", argv[1]);
	return 2;
}

static int cmd_read(int argc, char **argv, c_QM &qm)
{
	uint64_t addr, size = 8;

	if (argc < 2 || !parse_u64(argv[1], addr)) {
		fprintf(stderr, "用法: read <addr> [size]\n");
		return 2;
	}
	if (argc >= 3 && !parse_u64(argv[2], size)) {
		fprintf(stderr, "无效 size\n");
		return 2;
	}
	if (size == 0 || size > QM_MAX_IO_SIZE) {
		fprintf(stderr, "size 必须在 1..%zu\n", QM_MAX_IO_SIZE);
		return 2;
	}
	if (!ensure_bound(qm))
		return 1;

	std::vector<uint8_t> buf((size_t)size);
	if (!qm.read((uintptr_t)addr, buf.data(), buf.size())) {
		fail_errno("read");
		return 1;
	}
	printf("[+] read %zu bytes @ 0x%" PRIx64 "\n", buf.size(), addr);
	hexdump("    ", addr, buf.data(), buf.size());
	return 0;
}

static int cmd_write(int argc, char **argv, c_QM &qm)
{
	uint64_t addr;
	std::vector<uint8_t> data;

	if (argc < 3 || !parse_u64(argv[1], addr) || !parse_hex(argv[2], data)) {
		fprintf(stderr, "用法: write <addr> <hexdata>\n");
		return 2;
	}
	if (data.empty() || data.size() > QM_MAX_IO_SIZE) {
		fprintf(stderr, "数据长度必须在 1..%zu\n", QM_MAX_IO_SIZE);
		return 2;
	}
	if (!ensure_bound(qm))
		return 1;
	if (!qm.write((uintptr_t)addr, data.data(), data.size())) {
		fail_errno("write");
		return 1;
	}
	printf("[+] write %zu bytes @ 0x%" PRIx64 "\n", data.size(), addr);
	return 0;
}

static int cmd_batch(int argc, char **argv, c_QM &qm)
{
	bool is_write;

	if (argc < 3 ||
	    (strcmp(argv[1], "read") && strcmp(argv[1], "write"))) {
		fprintf(stderr,
			"用法: batch read <addr:size> ...\n"
			"      batch write <addr:hex> ...\n");
		return 2;
	}
	is_write = !strcmp(argv[1], "write");
	uint32_t n = (uint32_t)(argc - 2);
	if (n == 0 || n > 1024) {
		fprintf(stderr, "批量条目必须在 1..1024\n");
		return 2;
	}

	std::vector<uintptr_t> addrs(n);
	std::vector<size_t> sizes(n);
	std::vector<std::vector<uint8_t>> bufs(n);
	std::vector<void *> ptrs(n);
	size_t total = 0;

	for (uint32_t i = 0; i < n; ++i) {
		uint64_t addr;
		std::string rest;

		if (!split_addr_spec(argv[2 + i], addr, rest)) {
			fprintf(stderr, "无效条目: %s\n", argv[2 + i]);
			return 2;
		}
		addrs[i] = (uintptr_t)addr;
		if (is_write) {
			if (!parse_hex(rest.c_str(), bufs[i]) || bufs[i].empty()) {
				fprintf(stderr, "无效十六进制数据: %s\n", rest.c_str());
				return 2;
			}
			sizes[i] = bufs[i].size();
		} else {
			uint64_t sz;
			if (!parse_u64(rest.c_str(), sz) || sz == 0 ||
			    sz > QM_MAX_IO_SIZE) {
				fprintf(stderr, "无效 size: %s\n", rest.c_str());
				return 2;
			}
			sizes[i] = (size_t)sz;
			bufs[i].resize(sizes[i]);
		}
		total += sizes[i];
		if (total > 4 * QM_MAX_IO_SIZE) {
			fprintf(stderr, "批量总大小过大\n");
			return 2;
		}
	}
	for (uint32_t i = 0; i < n; ++i)
		ptrs[i] = bufs[i].data();

	if (!ensure_bound(qm))
		return 1;

	int ret;
	if (is_write)
		ret = qm.write_batch(addrs.data(), ptrs.data(), sizes.data(), n);
	else
		ret = qm.read_batch(addrs.data(), ptrs.data(), sizes.data(), n);
	if (ret < 0) {
		fail_errno(is_write ? "write_batch" : "read_batch");
		return 1;
	}
	printf("[+] %s_batch: %d/%u items succeeded\n",
	       is_write ? "write" : "read", ret, n);
	if (!is_write) {
		for (uint32_t i = 0; i < n; ++i) {
			printf("    item[%u] @ 0x%" PRIxPTR " size=%zu\n",
			       i, addrs[i], sizes[i]);
			hexdump("      ", (uint64_t)addrs[i],
				bufs[i].data(), bufs[i].size());
		}
	}
	return 0;
}

static int cmd_module_base(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr, "用法: module-base <basename> [offset]\n");
		return 2;
	}
	if (!ensure_bound(qm))
		return 1;

	uintptr_t base = qm.get_module_base(argv[1]);
	if (!base) {
		fprintf(stderr, "[-] 找不到模块 %s\n", argv[1]);
		return 1;
	}
	printf("[+] %s base = 0x%" PRIxPTR "\n", argv[1], base);
	if (argc >= 3) {
		uint64_t off;
		if (!parse_u64(argv[2], off)) {
			fprintf(stderr, "无效 offset\n");
			return 2;
		}
		uintptr_t p = qm.base_plus(argv[1], (uintptr_t)off);
		printf("[+] base + 0x%" PRIx64 " = 0x%" PRIxPTR "\n", off, p);
	}
	return 0;
}

static int cmd_hide_file(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr, "用法: hide-file <abs_path>\n");
		return 2;
	}
	/* OP_HIDE_FILE 的分发要求会话已绑定。 */
	if (!ensure_bound(qm))
		return 1;
	return check_ret("hide_file", qm.hide_file(argv[1])) ? 0 : 1;
}

static int cmd_hide_process(int argc, char **argv, c_QM &qm)
{
	pid_t pid;

	if (!optional_pid(argc, argv, 1, pid)) {
		fprintf(stderr, "用法: hide-process [pid]\n");
		return 2;
	}
	return check_ret("hide_process", qm.hide_process(pid)) ? 0 : 1;
}

static int cmd_unhide_all(c_QM &qm)
{
	return check_ret("unhide_all", qm.unhide_all()) ? 0 : 1;
}

static int cmd_kgsl_hide(int argc, char **argv, c_QM &qm)
{
	pid_t pid;

	if (!optional_pid(argc, argv, 1, pid)) {
		fprintf(stderr, "用法: kgsl-hide [pid]\n");
		return 2;
	}
	return check_ret("kgsl_hide", qm.kgsl_hide(pid)) ? 0 : 1;
}

static int cmd_kgsl_hook(c_QM &qm)
{
	return check_ret("kgsl_hook", qm.kgsl_hook()) ? 0 : 1;
}

static int cmd_module_hide(c_QM &qm)
{
	return check_ret("module_hide", qm.module_hide()) ? 0 : 1;
}

static int cmd_module_show(c_QM &qm)
{
	return check_ret("module_show", qm.module_show()) ? 0 : 1;
}

static int cmd_module_state(c_QM &qm)
{
	int ret = qm.module_state();

	if (ret < 0) {
		fail_errno("module_state");
		return 1;
	}
	printf("[+] module_state = %d (%s)\n", ret,
	       ret == QM_MODHIDE_OFF ? "OFF" :
	       ret == QM_MODHIDE_LIST ? "LIST" :
	       ret == QM_MODHIDE_FULL ? "FULL" : "?");
	return 0;
}

static int cmd_hide_mask(int argc, char **argv, c_QM &qm)
{
	uint64_t mask;

	if (argc < 2 || !parse_u64(argv[1], mask) || mask > 3) {
		fprintf(stderr, "用法: hide-mask <0..3>  (bit0=进程隐藏, bit1=GPU 隐藏)\n");
		return 2;
	}
	return check_ret("set_bind_hide_mask",
			 qm.set_bind_hide_mask((unsigned int)mask)) ? 0 : 1;
}

/* =========================================================================
 * 8. ACE / kgsl / 隐藏 / 模块隐藏
 * ========================================================================= */

static int cmd_ace(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: ace set [tgid]\n"
			"      ace features [mask]\n"
			"      ace toggle <bitmask> <0|1>\n"
			"      ace verbose <0|1>\n"
			"      ace inte <mode>\n"
			"      ace stat\n"
			"      ace pkgname [pid]\n");
		return 2;
	}
	if (!strcmp(argv[1], "set")) {
		pid_t pid;
		if (!optional_pid(argc, argv, 2, pid)) {
			fprintf(stderr, "用法: ace set [tgid]\n");
			return 2;
		}
		return check_ret("ace_set", qm.ace_set((uint32_t)pid)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "features")) {
		if (argc >= 3) {
			uint64_t mask;
			if (!parse_u64(argv[2], mask)) {
				fprintf(stderr, "无效 mask\n");
				return 2;
			}
			return check_ret("ace_set_features",
					 qm.ace_set_features((uint32_t)mask)) ? 0 : 1;
		}
		uint32_t f = 0;
		if (qm.ace_get_features(&f) < 0) {
			fail_errno("ace_get_features");
			return 1;
		}
		printf("[+] ace features = 0x%x\n", f);
		return 0;
	}
	if (!strcmp(argv[1], "toggle")) {
		uint64_t bit, on;
		if (argc < 4 || !parse_u64(argv[2], bit) ||
		    !parse_u64(argv[3], on) || on > 1) {
			fprintf(stderr, "用法: ace toggle <bitmask> <0|1>\n");
			return 2;
		}
		if (!check_ret("ace_enable_feature",
			       qm.ace_enable_feature((uint32_t)bit, on != 0)))
			return 1;
		uint32_t f = 0;
		if (qm.ace_get_features(&f) == 0)
			printf("[*] ace features now = 0x%x\n", f);
		return 0;
	}
	if (!strcmp(argv[1], "verbose")) {
		uint64_t on;
		if (argc < 3 || !parse_u64(argv[2], on) || on > 1) {
			fprintf(stderr, "用法: ace verbose <0|1>\n");
			return 2;
		}
		return check_ret("ace_verbose", qm.ace_verbose((int)on)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "inte")) {
		int32_t mode;
		if (argc < 3 || !parse_i32(argv[2], mode)) {
			fprintf(stderr, "用法: ace inte <mode>\n");
			return 2;
		}
		return check_ret("ace_inte", qm.ace_inte(mode)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "stat")) {
		ACE_STAT st;
		memset(&st, 0, sizeof(st));
		if (qm.ace_get_stat(&st) < 0) {
			fail_errno("ace_get_stat");
			return 1;
		}
		print_ace(st);
		return 0;
	}
	if (!strcmp(argv[1], "pkgname")) {
		pid_t pid;
		char pkg[ACE_PKGNAME_MAX];
		if (!optional_pid(argc, argv, 2, pid)) {
			fprintf(stderr, "用法: ace pkgname [pid]\n");
			return 2;
		}
		memset(pkg, 0, sizeof(pkg));
		if (qm.ace_get_pkgname((uint32_t)pid, pkg, sizeof(pkg)) < 0) {
			fail_errno("ace_get_pkgname");
			return 1;
		}
		printf("[+] ace pkgname(pid=%d) = '%s'\n", pid, pkg);
		return 0;
	}
	fprintf(stderr, "未知 ace 子命令: %s\n", argv[1]);
	return 2;
}

/* =========================================================================
 * 9. 共享内存 / pagehook / clonebp
 * ========================================================================= */

static int cmd_share(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: share alloc <size> [prot]\n"
			"      share free <target_va>\n"
			"      share demo [size]\n");
		return 2;
	}
	if (!strcmp(argv[1], "alloc")) {
		uint64_t size;
		uint64_t prot = PROT_READ | PROT_WRITE;
		if (argc < 3 || !parse_u64(argv[2], size) || !size ||
		    size > (64ULL << 20)) {
			fprintf(stderr, "用法: share alloc <size> [prot]\n");
			return 2;
		}
		if (argc >= 4 && !parse_u64(argv[3], prot)) {
			fprintf(stderr, "无效 prot\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		uintptr_t target_va = 0;
		size_t allocated = 0;
		uintptr_t caller = qm.share_alloc((size_t)size,
						  (uint32_t)prot,
						  &target_va, &allocated);
		if (!caller) {
			fail_errno("share_alloc");
			return 1;
		}
		printf("[+] share_alloc: target=0x%" PRIxPTR
		       " caller=0x%" PRIxPTR " allocated=%zu\n",
		       target_va, caller, allocated);
		printf("    注意：本程序退出时 c_QM 析构会 unbind，该共享页会被回收。\n");
		return 0;
	}
	if (!strcmp(argv[1], "free")) {
		uint64_t tva;
		if (argc < 3 || !parse_u64(argv[2], tva)) {
			fprintf(stderr, "用法: share free <target_va>\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		return check_ret("share_free",
				 qm.share_free((uintptr_t)tva)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "demo")) {
		if (g_target != getpid()) {
			fprintf(stderr, "[-] share demo 用本进程映射，--pid 必须等于自身 pid\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		return demo_sharemem(qm) ? 0 : 1;
	}
	fprintf(stderr, "未知 share 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_pagehook(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: pagehook install <addr> <hex>\n"
			"      pagehook remove <addr>\n"
			"      pagehook view <addr>\n"
			"      pagehook stat\n"
			"      pagehook demo\n");
		return 2;
	}
	if (!strcmp(argv[1], "install")) {
		uint64_t addr;
		std::vector<uint8_t> patch;

		if (argc < 4 || !parse_u64(argv[2], addr) ||
		    !parse_hex(argv[3], patch) || patch.empty() ||
		    patch.size() > PAGE_HOOK_PATCH_MAX) {
			fprintf(stderr, "用法: pagehook install <addr> <hex>\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		if (qm.page_hook((uintptr_t)addr, patch.data(),
				 (uint32_t)patch.size()) != 0) {
			fail_errno("page_hook");
			return 1;
		}
		printf("[+] page_hook installed @ 0x%" PRIx64 " (%zu bytes)\n",
		       addr, patch.size());
		printf("    注意：进程退出析构 c_QM 时会 unbind，驱动会清理本次 pagehook。\n");
		return 0;
	}
	if (!strcmp(argv[1], "remove")) {
		uint64_t addr;
		if (argc < 3 || !parse_u64(argv[2], addr)) {
			fprintf(stderr, "用法: pagehook remove <addr>\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		return check_ret("page_unhook",
				 qm.page_unhook((uintptr_t)addr)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "view")) {
		uint64_t addr;
		if (argc < 3 || !parse_u64(argv[2], addr)) {
			fprintf(stderr, "用法: pagehook view <addr>\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		return check_ret("page_set_view_data",
				 qm.page_set_view_data((uintptr_t)addr)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "stat")) {
		PAGEHOOK_STAT st;
		memset(&st, 0, sizeof(st));
		if (qm.page_hook_stat(&st) < 0) {
			fail_errno("pagehook_stat");
			return 1;
		}
		print_pagehook(st);
		return 0;
	}
	if (!strcmp(argv[1], "demo")) {
		if (g_target != getpid()) {
			fprintf(stderr, "[-] pagehook demo 用本进程页，--pid 必须等于自身 pid\n");
			return 2;
		}
		if (!ensure_bound(qm))
			return 1;
		return demo_pagehook(qm) ? 0 : 1;
	}
	fprintf(stderr, "未知 pagehook 子命令: %s\n", argv[1]);
	return 2;
}

static void make_clonebp_point(CLONEBP_POINT_CONFIG &pt, uint64_t addr,
			       uint32_t mode, uint32_t flags)
{
	memset(&pt, 0, sizeof(pt));
	pt.addr = addr;
	pt.mode = mode;
	pt.flags = flags;
}

static int cmd_clonebp(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: clonebp set <addr> [mode] [flags]\n"
			"      clonebp remove\n"
			"      clonebp config\n"
			"      clonebp records <slot> [cap]\n"
			"      clonebp set-record <slot> <addr> [mode] [flags]\n"
			"      clonebp clear-records [slot|-1]\n"
			"      clonebp refresh\n"
			"      clonebp timing <mode> <target_ns> <jitter_ns> <bailout_max>\n"
			"      clonebp del <slot>\n"
			"      clonebp rearm <slot>\n"
			"      clonebp demo\n");
		return 2;
	}
	if (!strcmp(argv[1], "set")) {
		uint64_t addr;
		uint64_t mode = CLONEBP_MODE_LOG, flags = 0;
		if (argc < 3 || !parse_u64(argv[2], addr)) {
			fprintf(stderr, "用法: clonebp set <addr> [mode] [flags]\n");
			return 2;
		}
		if (argc >= 4 && !parse_u64(argv[3], mode)) {
			fprintf(stderr, "无效 mode\n");
			return 2;
		}
		if (argc >= 5 && !parse_u64(argv[4], flags)) {
			fprintf(stderr, "无效 flags\n");
			return 2;
		}
		CLONEBP_POINT_CONFIG pt;
		make_clonebp_point(pt, addr, (uint32_t)mode, (uint32_t)flags);
		errno = 0;
		int n = qm.clonebp_set((uint32_t)g_target, &pt, 1);
		if (n < 0) {
			fail_errno("clonebp_set");
			return 1;
		}
		if (n == 0) {
			fprintf(stderr, "[-] clonebp_set 没有安装任何点\n");
			return 1;
		}
		printf("[+] clonebp_set: installed=%d (点会保留，使用 clonebp remove 清理)\n", n);
		return 0;
	}
	if (!strcmp(argv[1], "remove"))
		return check_ret("clonebp_remove", qm.clonebp_remove()) ? 0 : 1;
	if (!strcmp(argv[1], "config")) {
		CLONEBP_CONFIG cfg;
		memset(&cfg, 0, sizeof(cfg));
		if (qm.clonebp_get_config(&cfg) < 0) {
			fail_errno("clonebp_get_config");
			return 1;
		}
		print_clonebp_cfg(cfg);
		return 0;
	}
	if (!strcmp(argv[1], "records")) {
		int32_t slot;
		uint64_t cap = 16;
		if (argc < 3 || !parse_i32(argv[2], slot) || slot < 0 ||
		    (uint32_t)slot >= CLONEBP_MAX_POINTS) {
			fprintf(stderr, "用法: clonebp records <slot> [cap]\n");
			return 2;
		}
		if (argc >= 4 && !parse_u64(argv[3], cap)) {
			fprintf(stderr, "无效 cap\n");
			return 2;
		}
		if (cap == 0 || cap > CLONEBP_RECORD_MAX) {
			fprintf(stderr, "cap 必须在 1..%u\n", CLONEBP_RECORD_MAX);
			return 2;
		}
		std::vector<CLONEBP_RECORD> recs((size_t)cap);
		uint32_t count = 0;
		if (qm.clonebp_get_records((uint32_t)slot, 0, recs.data(),
					   (uint32_t)cap, &count) < 0) {
			fail_errno("clonebp_get_records");
			return 1;
		}
		printf("[+] clonebp_get_records: slot=%d count=%u\n", slot, count);
		for (uint32_t i = 0; i < count; ++i)
			printf("    rec[%u] trigger_pc=0x%" PRIx64
			       " hit_addr=0x%" PRIx64 " hits=%u\n",
			       i, recs[i].trigger_pc, recs[i].hit_addr,
			       recs[i].hits);
		return 0;
	}
	if (!strcmp(argv[1], "set-record")) {
		int32_t slot;
		uint64_t addr, mode = CLONEBP_MODE_LOG, flags = 0;
		if (argc < 4 || !parse_i32(argv[2], slot) || slot < 0 ||
		    (uint32_t)slot >= CLONEBP_MAX_POINTS ||
		    !parse_u64(argv[3], addr)) {
			fprintf(stderr, "用法: clonebp set-record <slot> <addr> [mode] [flags]\n");
			return 2;
		}
		if (argc >= 5 && !parse_u64(argv[4], mode)) {
			fprintf(stderr, "无效 mode\n");
			return 2;
		}
		if (argc >= 6 && !parse_u64(argv[5], flags)) {
			fprintf(stderr, "无效 flags\n");
			return 2;
		}
		CLONEBP_POINT_CONFIG pt;
		make_clonebp_point(pt, addr, (uint32_t)mode, (uint32_t)flags);
		return check_ret("clonebp_set_record",
				 qm_clonebp_set_record(qm, (uint32_t)g_target,
						       (uint32_t)slot, pt)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "clear-records")) {
		int32_t slot = -1;
		if (argc >= 3 && !parse_i32(argv[2], slot)) {
			fprintf(stderr, "用法: clonebp clear-records [slot|-1]\n");
			return 2;
		}
		return check_ret("clonebp_clear_records",
				 qm.clonebp_clear_records(slot)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "refresh"))
		return check_ret("clonebp_refresh", qm.clonebp_refresh()) ? 0 : 1;
	if (!strcmp(argv[1], "timing")) {
		uint64_t mode, target_ns, jitter_ns, bailout_max;
		if (argc < 6 ||
		    !parse_u64(argv[2], mode) ||
		    !parse_u64(argv[3], target_ns) ||
		    !parse_u64(argv[4], jitter_ns) ||
		    !parse_u64(argv[5], bailout_max)) {
			fprintf(stderr,
				"用法: clonebp timing <mode> <target_ns> <jitter_ns> <bailout_max>\n"
				"      注意：该 OP 是“设置后回读”，没有只读接口\n");
			return 2;
		}
		CLONEBP_TIMING_CONFIG cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.mode = (uint32_t)mode;
		cfg.target_ns = (uint32_t)target_ns;
		cfg.jitter_ns = (uint32_t)jitter_ns;
		cfg.bailout_max = (uint32_t)bailout_max;
		if (qm.clonebp_set_timing(&cfg) < 0) {
			fail_errno("clonebp_set_timing");
			return 1;
		}
		printf("[+] clonebp timing: mode=0x%x target_ns=%u jitter_ns=%u"
		       " bailout_max=%u cost_ns=%" PRIu64 " pad_ns=%" PRIu64
		       " evt_cnt=%" PRIu64 "\n",
		       cfg.mode, cfg.target_ns, cfg.jitter_ns,
		       cfg.bailout_max, cfg.cost_ns, cfg.pad_ns, cfg.evt_cnt);
		return 0;
	}
	if (!strcmp(argv[1], "del")) {
		int32_t slot;
		if (argc < 3 || !parse_i32(argv[2], slot) || slot < 0 ||
		    (uint32_t)slot >= CLONEBP_MAX_POINTS) {
			fprintf(stderr, "用法: clonebp del <slot>\n");
			return 2;
		}
		return check_ret("clonebp_del",
				 qm.clonebp_del((uint32_t)g_target,
						(uint32_t)slot)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "rearm")) {
		int32_t slot;
		if (argc < 3 || !parse_i32(argv[2], slot) || slot < 0 ||
		    (uint32_t)slot >= CLONEBP_MAX_POINTS) {
			fprintf(stderr, "用法: clonebp rearm <slot>\n");
			return 2;
		}
		return check_ret("clonebp_rearm",
				 qm.clonebp_rearm((uint32_t)g_target,
						  (uint32_t)slot)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "demo")) {
		if (g_target != getpid()) {
			fprintf(stderr, "[-] clonebp demo 用本进程页，--pid 必须等于自身 pid\n");
			return 2;
		}
		return demo_clonebp(qm) ? 0 : 1;
	}
	fprintf(stderr, "未知 clonebp 子命令: %s\n", argv[1]);
	return 2;
}


/* =========================================================================
 * 10. PT / ETM / GHOST / IPIBP / UXN
 * ========================================================================= */

static void pt_unsupported_hint(int e)
{
	if (e == EOPNOTSUPP || e == ENODEV)
		fprintf(stderr,
			"    提示：PT 需要完整模拟器（编译时 QM_FULL_EMU=1），"
			"并在加载时 init_level>=2\n");
}

static int cmd_pt(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: pt add <addr> <len> [kind]\n"
			"      pt del <addr>\n"
			"      pt clear\n"
			"      pt query\n"
			"      pt demo\n");
		return 2;
	}
	if (!strcmp(argv[1], "add")) {
		uint64_t addr, len, kind = 4;
		if (argc < 4 || !parse_u64(argv[2], addr) ||
		    !parse_u64(argv[3], len)) {
			fprintf(stderr, "用法: pt add <addr> <len> [kind]\n");
			return 2;
		}
		if (argc >= 5 && !parse_u64(argv[4], kind)) {
			fprintf(stderr, "无效 kind\n");
			return 2;
		}
		errno = 0;
		int ret = qm.pt_add((int32_t)g_target, addr, len, (uint32_t)kind);
		if (ret < 0) {
			int e = errno;
			fail_errno("pt_add");
			pt_unsupported_hint(e);
			return 1;
		}
		printf("[+] pt_add ok (tgid=%d va=0x%" PRIx64 " len=%" PRIu64
		       " kind=%" PRIu64 ")\n", g_target, addr, len, kind);
		return 0;
	}
	if (!strcmp(argv[1], "del")) {
		uint64_t addr;
		if (argc < 3 || !parse_u64(argv[2], addr)) {
			fprintf(stderr, "用法: pt del <addr>\n");
			return 2;
		}
		return check_ret("pt_del",
				 qm.pt_del((int32_t)g_target, addr)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "clear")) {
		if (qm.pt_clear() < 0) {
			fail_errno("pt_clear");
			return 1;
		}
		printf("[+] pt_clear ok\n");
		return 0;
	}
	if (!strcmp(argv[1], "query")) {
		c_QM::pt_stat st[8];
		memset(st, 0, sizeof(st));
		int ret = qm.pt_query(st, 8);
		if (ret < 0) {
			fail_errno("pt_query");
			return 1;
		}
		printf("[+] pt slots = %d\n", ret);
		for (int i = 0; i < ret && i < 8; ++i)
			print_pt_slot(st[i]);
		return 0;
	}
	if (!strcmp(argv[1], "demo")) {
		if (g_target != getpid()) {
			fprintf(stderr, "[-] pt demo 用本进程页，--pid 必须等于自身 pid\n");
			return 2;
		}
		return demo_pt(qm) ? 0 : 1;
	}
	fprintf(stderr, "未知 pt 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_etm(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: etm start <cpu> <start> <stop>\n"
			"      etm stop\n"
			"      etm read <cap>\n"
			"      etm stat\n");
		return 2;
	}
	if (!strcmp(argv[1], "start")) {
		int32_t cpu;
		uint64_t start, stop;
		if (argc < 5 || !parse_i32(argv[2], cpu) ||
		    !parse_u64(argv[3], start) || !parse_u64(argv[4], stop)) {
			fprintf(stderr, "用法: etm start <cpu> <start> <stop>\n");
			return 2;
		}
		return check_ret("etm_start",
				 qm.etm_start(cpu, start, stop)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "stop"))
		return check_ret("etm_stop", qm.etm_stop()) ? 0 : 1;
	if (!strcmp(argv[1], "read")) {
		uint64_t cap;
		if (argc < 3 || !parse_u64(argv[2], cap) ||
		    cap == 0 || cap > (1024ULL * 1024ULL)) {
			fprintf(stderr, "用法: etm read <cap> (1..1048576)\n");
			return 2;
		}
		std::vector<uint8_t> buf((size_t)cap);
		int ret = qm.etm_read(buf.data(), cap);
		if (ret < 0) {
			fail_errno("etm_read");
			return 1;
		}
		printf("[+] etm_read: %d bytes\n", ret);
		size_t show = (size_t)ret < 64 ? (size_t)ret : 64;
		hexdump("    ", 0, buf.data(), show);
		return 0;
	}
	if (!strcmp(argv[1], "stat")) {
		struct c_QM::etm_stat st;
		memset(&st, 0, sizeof(st));
		if (qm.etm_stat(&st) < 0) {
			fail_errno("etm_stat");
			return 1;
		}
		print_etm(st);
		return 0;
	}
	fprintf(stderr, "未知 etm 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_ghost(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: ghost reserve <size> [near]\n"
			"      ghost write <base> <hex>\n"
			"      ghost info\n"
			"      ghost destroy\n"
			"      ghost demo\n");
		return 2;
	}
	if (!strcmp(argv[1], "reserve")) {
		uint64_t size, near = 0, base = 0;
		if (argc < 3 || !parse_u64(argv[2], size) || !size) {
			fprintf(stderr, "用法: ghost reserve <size> [near]\n");
			return 2;
		}
		if (argc >= 4 && !parse_u64(argv[3], near)) {
			fprintf(stderr, "无效 near\n");
			return 2;
		}
		if (!qm_ghost_reserve(qm, size, near, &base)) {
			fail_errno("ghost_reserve");
			return 1;
		}
		printf("[+] ghost_reserve: base=0x%" PRIx64 " size=%" PRIu64 "\n",
		       base, size);
		printf("    注意：该影子区会保留，直至 ghost destroy、目标退出，或发生 bind/unbind 目标清理。\n");
		return 0;
	}
	if (!strcmp(argv[1], "write")) {
		uint64_t base;
		std::vector<uint8_t> data;
		if (argc < 4 || !parse_u64(argv[2], base) ||
		    !parse_hex(argv[3], data) || data.empty()) {
			fprintf(stderr, "用法: ghost write <base> <hex>\n");
			return 2;
		}
		return check_ret("ghost_write",
				 qm.ghost_write(base, data.data(), data.size())) ? 0 : 1;
	}
	if (!strcmp(argv[1], "info")) {
		struct c_QM::ghost_info gi;
		memset(&gi, 0, sizeof(gi));
		if (qm.ghost_info((int32_t)g_target, &gi) < 0) {
			fail_errno("ghost_info");
			return 1;
		}
		printf("[+] ghost_info: active=%d tgid=%d base=0x%" PRIx64
		       " size=%" PRIu64 " written=%" PRIu64 " status=%d\n",
		       gi.active, gi.tgid, gi.base, gi.size, gi.written, gi.status);
		return 0;
	}
	if (!strcmp(argv[1], "destroy"))
		return check_ret("ghost_destroy",
				 qm.ghost_destroy((int32_t)g_target)) ? 0 : 1;
	if (!strcmp(argv[1], "demo"))
		return demo_ghost(qm) ? 0 : 1;
	fprintf(stderr, "未知 ghost 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_ipibp(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: ipibp query [tid]\n"
			"      ipibp set <slot> <addr> [ctl]\n"
			"      ipibp enable <slot> | disable <slot> | clear\n"
			"      ipibp set-tid <slot> <tid> <addr> <type> <len>\n"
			"      ipibp enable-tid <slot> <tid> | disable-tid <slot> <tid>\n"
			"      ipibp clear-tid <tid> | query-tid <tid>\n"
			"      type: 0=X 1=R 2=W 3=RW; len: 0=default 1=1B 2=2B 3=4B 4=8B\n");
		return 2;
	}
	if (!strcmp(argv[1], "query")) {
		uint32_t tid = 0;
		if (argc >= 3) {
			uint64_t v;
			if (!parse_u64(argv[2], v) || v > UINT32_MAX) {
				fprintf(stderr, "无效 tid\n");
				return 2;
			}
			tid = (uint32_t)v;
		}
		ipibp_stat st;
		memset(&st, 0, sizeof(st));
		int qret = tid ? qm.ipibp_query_tid(tid, &st)
		               : qm.ipibp_query(&st);
		if (qret < 0) {
			fail_errno("ipibp query");
			return 1;
		}
		print_ipibp(st);
		return 0;
	}
	if (!strcmp(argv[1], "set")) {
		uint64_t slot, addr, ctl = IPIBP_BCR_PMC;
		if (argc < 4 || !parse_u64(argv[2], slot) ||
		    !parse_u64(argv[3], addr) || slot > UINT32_MAX) {
			fprintf(stderr, "用法: ipibp set <slot> <addr> [ctl]\n");
			return 2;
		}
		if (argc >= 5 && !parse_u64(argv[4], ctl)) {
			fprintf(stderr, "无效 ctl\n");
			return 2;
		}
		return check_ret("ipibp_set",
				 qm.ipibp_set((uint32_t)slot, addr,
					      (uint32_t)ctl)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "enable") || !strcmp(argv[1], "disable")) {
		uint64_t slot;
		if (argc < 3 || !parse_u64(argv[2], slot) || slot > UINT32_MAX) {
			fprintf(stderr, "用法: ipibp enable|disable <slot>\n");
			return 2;
		}
		bool en = !strcmp(argv[1], "enable");
		int ret = en ? qm.ipibp_enable((uint32_t)slot)
			     : qm.ipibp_disable((uint32_t)slot);
		return check_ret(en ? "ipibp_enable" : "ipibp_disable", ret) ? 0 : 1;
	}
	if (!strcmp(argv[1], "clear"))
		return check_ret("ipibp_clear", qm.ipibp_clear()) ? 0 : 1;
	if (!strcmp(argv[1], "set-tid")) {
		uint64_t slot, tid, addr, type, len;
		if (argc < 7 ||
		    !parse_u64(argv[2], slot) || !parse_u64(argv[3], tid) ||
		    !parse_u64(argv[4], addr) || !parse_u64(argv[5], type) ||
		    !parse_u64(argv[6], len) || tid == 0 || slot > UINT32_MAX ||
		    type > 15 || len > 15) {
			fprintf(stderr,
				"用法: ipibp set-tid <slot> <tid> <addr> <type> <len>\n");
			return 2;
		}
		return check_ret("ipibp_set_tid",
				 qm.ipibp_set_tid((uint32_t)slot, (uint32_t)tid,
						  addr, (uint32_t)type,
						  (uint32_t)len)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "enable-tid") || !strcmp(argv[1], "disable-tid")) {
		uint64_t slot, tid;
		if (argc < 4 || !parse_u64(argv[2], slot) ||
		    !parse_u64(argv[3], tid) || tid == 0) {
			fprintf(stderr, "用法: ipibp enable-tid|disable-tid <slot> <tid>\n");
			return 2;
		}
		bool en = !strcmp(argv[1], "enable-tid");
		int ret = en ? qm.ipibp_enable_tid((uint32_t)slot, (uint32_t)tid)
			     : qm.ipibp_disable_tid((uint32_t)slot, (uint32_t)tid);
		return check_ret(en ? "ipibp_enable_tid" : "ipibp_disable_tid",
				 ret) ? 0 : 1;
	}
	if (!strcmp(argv[1], "clear-tid")) {
		uint64_t tid;
		if (argc < 3 || !parse_u64(argv[2], tid) || tid == 0) {
			fprintf(stderr, "用法: ipibp clear-tid <tid>\n");
			return 2;
		}
		return check_ret("ipibp_clear_tid",
				 qm.ipibp_clear_tid((uint32_t)tid)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "query-tid")) {
		uint64_t tid;
		ipibp_stat st;
		if (argc < 3 || !parse_u64(argv[2], tid) || tid == 0) {
			fprintf(stderr, "用法: ipibp query-tid <tid>\n");
			return 2;
		}
		memset(&st, 0, sizeof(st));
		if (qm.ipibp_query_tid((uint32_t)tid, &st) < 0) {
			fail_errno("ipibp query-tid");
			return 1;
		}
		print_ipibp(st);
		return 0;
	}
	fprintf(stderr, "未知 ipibp 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_uxn(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: uxn query <addr>\n"
			"      uxn arm <addr>\n"
			"      uxn disarm <addr>\n"
			"      uxn demo\n");
		return 2;
	}
	if (!strcmp(argv[1], "query") || !strcmp(argv[1], "arm") ||
	    !strcmp(argv[1], "disarm")) {
		uint64_t addr;
		if (argc < 3 || !parse_u64(argv[2], addr)) {
			fprintf(stderr, "用法: uxn query|arm|disarm <addr>\n");
			return 2;
		}
		uint64_t orig = 0;
		uint32_t state = 0;
		int ret;
		if (!strcmp(argv[1], "query")) {
			ret = qm.uxn((int32_t)g_target, UXN_ACTION_QUERY,
				     (uintptr_t)addr, &orig, &state);
			if (ret < 0) {
				fail_errno("uxn query");
				return 1;
			}
			printf("[+] uxn query: state=%u orig_pte=0x%" PRIx64 "\n",
			       state, orig);
			return 0;
		}
		if (!strcmp(argv[1], "arm"))
			ret = qm.uxn_arm((int32_t)g_target, (uintptr_t)addr, &orig);
		else
			ret = qm.uxn_disarm((int32_t)g_target, (uintptr_t)addr);
		if (ret < 0) {
			fail_errno(!strcmp(argv[1], "arm") ? "uxn_arm" : "uxn_disarm");
			return 1;
		}
		if (!strcmp(argv[1], "arm")) {
			printf("[+] uxn_arm ok, orig_pte=0x%" PRIx64 "\n", orig);
			printf("    注意：arm 会保留，直至 uxn disarm、目标退出，或发生 bind/unbind 目标清理。\n");
		} else {
			printf("[+] uxn_disarm ok\n");
		}
		return 0;
	}
	if (!strcmp(argv[1], "demo")) {
		if (g_target != getpid()) {
			fprintf(stderr, "[-] uxn demo 用本进程页，--pid 必须等于自身 pid\n");
			return 2;
		}
		return demo_uxn(qm) ? 0 : 1;
	}
	fprintf(stderr, "未知 uxn 子命令: %s\n", argv[1]);
	return 2;
}

/* =========================================================================
 * 11. 触控 / 陀螺仪 / UDP
 * ========================================================================= */

static void touch_hint(int e)
{
	if (e == EOPNOTSUPP)
		fprintf(stderr,
			"    提示：触摸注入默认关闭，需加载时 touch=1；"
			"touch_mode=0 接管真实设备 / 1 虚拟 input 设备\n");
}

static int cmd_touch(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: touch status\n"
			"      touch event <slot> <x> <y> <down0|1>\n"
			"      touch tap <x> <y> [slot]\n");
		return 2;
	}
	if (!strcmp(argv[1], "status")) {
		touch_status ts;
		memset(&ts, 0, sizeof(ts));
		if (qm.touch_status(&ts) < 0) {
			fail_errno("touch_status");
			return 1;
		}
		print_touch(ts);
		return 0;
	}
	if (!strcmp(argv[1], "event")) {
		int32_t slot, x, y;
		uint64_t down;
		if (argc < 6 ||
		    !parse_i32(argv[2], slot) || !parse_i32(argv[3], x) ||
		    !parse_i32(argv[4], y) || !parse_u64(argv[5], down) ||
		    down > 1) {
			fprintf(stderr, "用法: touch event <slot> <x> <y> <down0|1>\n");
			return 2;
		}
		/* 注意：头文件里的 touch() 参数顺序是 slot, x, y, down。 */
		errno = 0;
		int ret = qm.touch(slot, x, y, (int)down);
		if (ret < 0) {
			int e = errno;
			fail_errno("touch");
			touch_hint(e);
			return 1;
		}
		printf("[+] touch event ok\n");
		return 0;
	}
	if (!strcmp(argv[1], "tap")) {
		int32_t x, y, slot = 0;
		if (argc < 4 || !parse_i32(argv[2], x) || !parse_i32(argv[3], y)) {
			fprintf(stderr, "用法: touch tap <x> <y> [slot]\n");
			return 2;
		}
		if (argc >= 5 && !parse_i32(argv[4], slot)) {
			fprintf(stderr, "无效 slot\n");
			return 2;
		}
		errno = 0;
		int ret = qm.touch_down(x, y, slot);
		if (ret < 0) {
			int e = errno;
			fail_errno("touch_down");
			touch_hint(e);
			return 1;
		}
		usleep(50000);
		ret = qm.touch_up(x, y, slot);
		if (ret < 0) {
			int e = errno;
			fail_errno("touch_up");
			touch_hint(e);
			return 1;
		}
		printf("[+] touch tap ok (x=%d y=%d slot=%d)\n", x, y, slot);
		return 0;
	}
	fprintf(stderr, "未知 touch 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_vinput(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: vinput init [slots]\n"
			"      vinput event <slot> <x> <y> <touching0|1>\n"
			"      vinput active\n"
			"      vinput tap <x> <y> [slot]\n");
		return 2;
	}
	if (!strcmp(argv[1], "init")) {
		int slots = 10;
		if (argc >= 3) {
			uint64_t v;
			if (!parse_u64(argv[2], v) || v > 10) {
				fprintf(stderr, "slots 范围 0..10\n");
				return 2;
			}
			slots = (int)v;
		}
		if (qm.vinput_init(slots) < 0) {
			fail_errno("vinput_init");
			return 1;
		}
		printf("[+] vinput_init ok, active slots=%d\n", qm.vinput_active());
		return 0;
	}
	if (!strcmp(argv[1], "event")) {
		int32_t slot, x, y;
		uint64_t touching;
		if (argc < 6 || !parse_i32(argv[2], slot) ||
		    !parse_i32(argv[3], x) || !parse_i32(argv[4], y) ||
		    !parse_u64(argv[5], touching) || touching > 1 ||
		    slot < 0 || x < 0 || x > 0x7fff || y < 0 || y > 0x7fff) {
			fprintf(stderr,
				"用法: vinput event <slot> <x> <y> <touching0|1>"
				" (x/y 0..32767)\n");
			return 2;
		}
		if (qm.vinput_event(slot, x, y, (int)touching) < 0) {
			fail_errno("vinput_event");
			return 1;
		}
		printf("[+] vinput_event ok\n");
		return 0;
	}
	if (!strcmp(argv[1], "active")) {
		printf("[+] vinput active slots = %d\n", qm.vinput_active());
		return 0;
	}
	if (!strcmp(argv[1], "tap")) {
		int32_t x, y, slot = 0;
		if (argc < 4 || !parse_i32(argv[2], x) || !parse_i32(argv[3], y) ||
		    x < 0 || x > 0x7fff || y < 0 || y > 0x7fff) {
			fprintf(stderr, "用法: vinput tap <x> <y> [slot]\n");
			return 2;
		}
		if (argc >= 5 && !parse_i32(argv[4], slot)) {
			fprintf(stderr, "无效 slot\n");
			return 2;
		}
		if (qm.vinput_active() == 0) {
			if (qm.vinput_init(10) < 0) {
				fail_errno("vinput_init");
				return 1;
			}
		}
		errno = 0;
		if (qm.vinput_event(slot, x, y, 1) < 0) {
			fail_errno("vinput_event(down)");
			return 1;
		}
		usleep(50000);
		if (qm.vinput_event(slot, x, y, 0) < 0) {
			fail_errno("vinput_event(up)");
			return 1;
		}
		printf("[+] vinput tap ok (x=%d y=%d slot=%d)\n", x, y, slot);
		return 0;
	}
	fprintf(stderr, "未知 vinput 子命令: %s\n", argv[1]);
	return 2;
}

static void gyro_inner_hint(const char *what, int32_t inner)
{
	if (inner < 0)
		fprintf(stderr, "    内核内层返回 %s: %s (%d)\n",
			what, strerror(-inner), inner);
	else if (inner > 0)
		fprintf(stderr, "    内核内层返回 %s: %d\n", what, inner);
}

static int cmd_gyro(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: gyro setup <convert_offset> <api 0|1>\n"
			"      gyro motion <x> <y> <enabled0|1>\n"
			"      gyro get\n"
			"      gyro disable\n"
			"      gyro demo <convert_offset> <api> <x> <y>\n"
			"    说明：setup 后的 motion 必须由同一个进程发起（owner 校验）。\n");
		return 2;
	}
	if (!strcmp(argv[1], "setup")) {
		uint64_t offset, api;
		if (argc < 4 || !parse_u64(argv[2], offset) ||
		    !parse_u64(argv[3], api) || api > 1 || offset == 0) {
			fprintf(stderr, "用法: gyro setup <convert_offset> <api 0|1>\n");
			return 2;
		}
		int32_t inner = 0;
		errno = 0;
		int ret = qm.ksgyro_setup((uint32_t)offset, (uint32_t)api, &inner);
		if (ret < 0) {
			fail_errno("ksgyro_setup ioctl");
			return 1;
		}
		printf("[+] ksgyro_setup ioctl ok, inner result=%d\n", inner);
		gyro_inner_hint("ksgyro_setup", inner);
		ks_gyro_state st;
		if (qm.ksgyro_get(&st) == 0)
			print_gyro(st);
		return inner < 0 ? 1 : 0;
	}
	if (!strcmp(argv[1], "motion")) {
		float x, y;
		uint64_t enabled;
		if (argc < 5 || !parse_f32(argv[2], x) ||
		    !parse_f32(argv[3], y) || !parse_u64(argv[4], enabled) ||
		    enabled > 1) {
			fprintf(stderr, "用法: gyro motion <x> <y> <enabled0|1>\n");
			return 2;
		}
		int32_t inner = 0;
		errno = 0;
		int ret = qm.ksgyro_motion(x, y, enabled != 0, &inner);
		if (ret < 0) {
			fail_errno("ksgyro_motion ioctl");
			return 1;
		}
		printf("[+] ksgyro_motion ioctl ok, inner result=%d\n", inner);
		gyro_inner_hint("ksgyro_motion", inner);
		ks_gyro_state st;
		if (qm.ksgyro_get(&st) == 0)
			print_gyro(st);
		return inner < 0 ? 1 : 0;
	}
	if (!strcmp(argv[1], "get")) {
		ks_gyro_state st;
		if (qm.ksgyro_get(&st) < 0) {
			fail_errno("OP_KSGYRO_GET");
			return 1;
		}
		print_gyro(st);
		return 0;
	}
	if (!strcmp(argv[1], "disable")) {
		int ret = qm.ksgyro_disable();
		if (ret < 0) {
			fail_errno("ksgyro_disable");
			return 1;
		}
		printf("[+] ksgyro_disable ok\n");
		return 0;
	}
	if (!strcmp(argv[1], "demo")) {
		uint64_t offset, api;
		float x, y;
		if (argc < 6 || !parse_u64(argv[2], offset) ||
		    !parse_u64(argv[3], api) || !parse_f32(argv[4], x) ||
		    !parse_f32(argv[5], y) || offset == 0 || api > 1) {
			fprintf(stderr,
				"用法: gyro demo <convert_offset> <api> <x> <y>\n");
			return 2;
		}
		int32_t inner = 0;
		errno = 0;
		int ret = qm.ksgyro_setup((uint32_t)offset,
					  (uint32_t)api, &inner);
		if (ret < 0) {
			fail_errno("ksgyro_setup ioctl");
			return 1;
		}
		printf("[+] setup inner=%d\n", inner);
		if (inner < 0) {
			gyro_inner_hint("ksgyro_setup", inner);
			return 1;
		}
		errno = 0;
		ret = qm.ksgyro_motion(x, y, true, &inner);
		if (ret < 0) {
			fail_errno("ksgyro_motion ioctl");
			return 1;
		}
		printf("[+] motion inner=%d\n", inner);
		if (inner < 0) {
			gyro_inner_hint("ksgyro_motion", inner);
			return 1;
		}
		ks_gyro_state st;
		if (qm.ksgyro_get(&st) == 0)
			print_gyro(st);
		if (qm.ksgyro_disable() < 0)
			fail_errno("ksgyro_disable");
		else
			printf("[+] gyro disabled\n");
		return 0;
	}
	fprintf(stderr, "未知 gyro 子命令: %s\n", argv[1]);
	return 2;
}

static int cmd_udp(int argc, char **argv, c_QM &qm)
{
	if (argc < 2) {
		fprintf(stderr,
			"用法: udp init <min_payload> <max_payload>\n"
			"      udp read [max_count 1..32]\n"
			"      udp stop\n");
		return 2;
	}
	if (!strcmp(argv[1], "init")) {
		uint64_t min_len, max_len;
		if (argc < 4 || !parse_u64(argv[2], min_len) ||
		    !parse_u64(argv[3], max_len) ||
		    max_len > UDP_CAP_MAX_PAYLOAD) {
			fprintf(stderr, "用法: udp init <min_payload> <max_payload>\n");
			return 2;
		}
		if (min_len > max_len && max_len != 0)
			fprintf(stderr, "[!] min_payload > max_payload，将抓不到包\n");
		return check_ret("udp_init",
				 qm.udp_init(g_target, (uint32_t)min_len,
					     (uint32_t)max_len)) ? 0 : 1;
	}
	if (!strcmp(argv[1], "read")) {
		uint64_t max_count = 8;
		if (argc >= 3 && (!parse_u64(argv[2], max_count) ||
				  max_count == 0 || max_count > UDP_CAP_READ_MAX)) {
			fprintf(stderr, "max_count 范围 1..%u\n", UDP_CAP_READ_MAX);
			return 2;
		}
		std::vector<udp_cap_packet> pkts((size_t)max_count);
		uint32_t out_count = 0;
		uint64_t captured = 0, overflow = 0;
		if (qm.udp_read(pkts.data(), (uint32_t)max_count, &out_count,
				&captured, &overflow) < 0) {
			fail_errno("udp_read");
			return 1;
		}
		printf("[+] udp_read: out_count=%u captured=%" PRIu64
		       " overflow=%" PRIu64 "\n",
		       out_count, captured, overflow);
		for (uint32_t i = 0; i < out_count; ++i) {
			const udp_cap_packet &p = pkts[i];
			printf("    pkt[%u] src=0x%08x:%u dst=0x%08x:%u"
			       " payload_len=%u flags=0x%x uid=%u seq=%" PRIu64
			       " ts_ns=%" PRIu64 " reserved=%u\n",
			       i, p.src_ip, p.src_port, p.dst_ip, p.dst_port,
			       p.payload_len, p.flags, p.sock_uid, p.seq,
			       p.ts_ns, p.reserved);
			size_t n = p.payload_len < sizeof(p.payload) ?
				   p.payload_len : sizeof(p.payload);
			size_t show = n < 16 ? n : 16;
			hexdump("        ", 0, p.payload, show);
		}
		return 0;
	}
	if (!strcmp(argv[1], "stop"))
		return check_ret("udp_stop", qm.udp_stop()) ? 0 : 1;
	fprintf(stderr, "未知 udp 子命令: %s\n", argv[1]);
	return 2;
}

/* =========================================================================
 * 12. Selftest
 * ========================================================================= */

static int cmd_selftest(c_QM &qm)
{
	int failures = 0;
	bool ok;

	if (g_target != getpid()) {
		fprintf(stderr, "[-] selftest 会操作本进程内存页，--pid 必须等于自身 pid\n");
		return 2;
	}

	printf("[*] selftest: pid=%d euid=%d uid=%d\n", getpid(), geteuid(), getuid());
	query_all(qm);

	if (!ensure_bound(qm))
		return 1;

	std::string exe = self_exe_name();
	if (!exe.empty()) {
		uintptr_t base = qm.get_module_base(exe.c_str());
		if (base) {
			printf("[+] get_module_base(%s) = 0x%" PRIxPTR "\n",
			       exe.c_str(), base);
			printf("[+] base_plus(%s, 0x10) = 0x%" PRIxPTR "\n",
			       exe.c_str(), qm.base_plus(exe.c_str(), 0x10));
		} else {
			printf("[*] get_module_base(%s) 未找到（可尝试 libc.so）\n",
			       exe.c_str());
		}
	}

	ok = demo_memory(qm);
	if (!ok) failures++;
	ok = demo_sharemem(qm);
	if (!ok) failures++;
	ok = demo_pagehook(qm);
	if (!ok) failures++;
	ok = demo_clonebp(qm);
	if (!ok) failures++;
	ok = demo_uxn(qm);
	if (!ok) failures++;
	ok = demo_pt(qm);
	if (!ok) failures++;
	ok = demo_ghost(qm);
	if (!ok) failures++;

	printf("\n== paras 通道 ==\n");
	if (qm.paras_mode() == QM_PARAS_URING) {
		errno = 0;
		long r = qm.xfer_paras(OP_CHAN_INFO, 0);
		if (r == (long)QM_CHAN_INFO_MAGIC)
			printf("[+] xfer_paras(OP_CHAN_INFO) = 0x%lx\n", r);
		else {
			printf("[-] xfer_paras(OP_CHAN_INFO) = 0x%lx\n", r);
			failures++;
		}
	} else {
		printf("[*] paras 未启用（非 uring 模式），跳过 xfer_paras 验证\n");
	}

	if (qm.unbind() != 0) {
		fail_errno("unbind");
		failures++;
	} else {
		printf("[+] unbind ok\n");
	}

	printf("\n[*] selftest 完成，失败项=%d\n", failures);
	return failures ? 1 : 0;
}

/* =========================================================================
 * 13. 共享页通道（可选，需要 insmod QM.ko transport=2）
 * ========================================================================= */

static int cmd_shared_demo(int argc, char **argv)
{
	(void)argc;
	(void)argv;

	int transport = -1;
	if (read_param_int("transport", transport) && transport != 2) {
		fprintf(stderr,
			"[-] 当前模块 transport=%d，共享页通道未启用；"
			"请用 transport=2 重新加载\n", transport);
		return 1;
	}

	int r = QM_chan_open(nullptr);
	if (r) {
		fprintf(stderr, "[-] QM_chan_open 失败: %s (%d)\n",
			strerror(-r), r);
		return 1;
	}

	long info = -1;
	for (int i = 0; i < 20; ++i) {
		usleep(100000);
		info = QM_chan_call(WREQ_IOCTL_OP, OP_CHAN_INFO, 0);
		if (info == (long)QM_CHAN_INFO_MAGIC)
			break;
	}
	if (info != (long)QM_CHAN_INFO_MAGIC) {
		fprintf(stderr,
			"[-] 共享页通道未连上（2 秒超时）。"
			"检查 transport=2、init_level>=1、chan_comm/chan_page_va\n");
		QM_chan_close();
		return 1;
	}
	printf("[+] shared chan OP_CHAN_INFO = 0x%lx (connected)\n", info);

	volatile uint64_t local = 0;
	uint64_t nv = 0x1122334455667788ULL;
	uint64_t rv = 0;
	long wr = QM_chan_write((uint64_t)(uintptr_t)&local, &nv, sizeof(nv));
	long rd = QM_chan_read((uint64_t)(uintptr_t)&local, &rv, sizeof(rv));
	printf("[+] shared chan VMEM write=%ld read=%ld value=0x%016" PRIx64 "\n",
	       wr, rd, rv);

	QM_chan_close();
	return (wr == (long)sizeof(nv) && rd == (long)sizeof(rv) &&
		rv == nv) ? 0 : 1;
}

/* =========================================================================
 * 14. 命令分发
 * ========================================================================= */

static void usage(const char *argv0)
{
	printf(
		"用法: %s [--pid PID] <命令> [参数...]\n"
		"  PID 缺省为当前进程；只有需要会话的命令才会自动 bind。\n"
		"  需要 root/CAP_SYS_ADMIN；建议在测试设备上运行。\n"
		"\n"
		"驱动/会话:\n"
		"  probe | info | diag | stats\n"
		"  session                      bind/读写演示/unbind\n"
		"  unbind                       清理全局会话/上次中断残留\n"
		"  mode fast|safe\n"
		"  paras state|call             paras=uring 通道\n"
		"\n"
		"内存与模块:\n"
		"  read <addr> [size]           write <addr> <hex>\n"
		"  batch read <addr:size> ...   batch write <addr:hex> ...\n"
		"  module-base <basename> [offset]\n"
		"  hide-file <path> | hide-process [pid] | unhide-all\n"
		"  kgsl-hide [pid] | kgsl-hook\n"
		"  hide-mask <0..3>\n"
		"\n"
		"ACE / 模块隐藏:\n"
		"  ace set [tgid] | features [mask] | toggle <mask> <0|1>\n"
		"  ace verbose <0|1> | inte <mode> | stat | pkgname [pid]\n"
		"  module-hide | module-show | module-state\n"
		"\n"
		"共享内存 / pagehook / clonebp:\n"
		"  share alloc <size> [prot] | free <target_va> | demo\n"
		"  pagehook install <addr> <hex> | remove <addr> | view <addr>\n"
		"  pagehook stat | demo\n"
		"  clonebp set <addr> [mode] [flags] | remove | config\n"
		"  clonebp records <slot> [cap] | set-record <slot> <addr> [mode] [flags]\n"
		"  clonebp clear-records [slot] | refresh\n"
		"  clonebp timing <mode> <target_ns> <jitter_ns> <bailout_max>\n"
		"  clonebp del <slot> | rearm <slot> | demo\n"
		"\n"
		"断点 / 追踪 / 影子页 / 虚拟输入:\n"
		"  pt add <addr> <len> [kind] | del <addr> | clear | query | demo\n"
		"  etm start <cpu> <start> <stop> | stop | read <cap> | stat\n"
		"  ghost reserve <size> [near] | write <base> <hex> | info | destroy | demo\n"
		"  ipibp query [tid] | set <slot> <addr> [ctl] | enable <slot>\n"
		"  ipibp disable <slot> | clear | set-tid <slot> <tid> <addr> <type> <len>\n"
		"  ipibp enable-tid <slot> <tid> | disable-tid ... | clear-tid <tid>\n"
		"  ipibp query-tid <tid>\n"
		"  uxn query <addr> | arm <addr> | disarm <addr> | demo\n"
		"  touch status | event <slot> <x> <y> <down> | tap <x> <y> [slot]\n"
		"  vinput init [slots] | event <slot> <x> <y> <touching> | active\n"
		"  vinput tap <x> <y> [slot]\n"
		"\n"
		"陀螺仪 / UDP / 自检 / 备用通道:\n"
		"  gyro setup <offset> <api> | motion <x> <y> <enabled> | get | disable\n"
		"  gyro demo <offset> <api> <x> <y>\n"
		"  udp init <min> <max> | read [count] | stop\n"
		"  selftest                     查询 + 本进程安全演示 + 清理\n"
		"  shared-demo                  共享页通道（transport=2）\n"
		"\n"
		"说明:\n"
		"  - 驱动只有一个全局会话；任何一次 bind/unbind（包括 read 等需要\n"
		"    会话的命令自动 bind 后退出）都会触发目标清理，可能清掉该 pid\n"
		"    名下的 UXN/PT/GHOST/pagehook/sharemem/ACE/touch 等状态。\n"
		"    需要连续操作时，请在同一个常驻进程里持有 c_QM 对象。\n"
		"  - clonebp、UDP、隐藏、ACE、模块隐藏、VINPUT 设备等是全局状态，\n"
		"    需要使用对应的 remove/destroy/stop/disable 命令。\n"
		"  - touch 需要加载参数 touch=1；PT 需要 QM_FULL_EMU=1；\n"
		"    shared-demo 需要 transport=2。\n",
		argv0);
}

int main(int argc, char **argv)
{
	int i = 1;
	pid_t target = getpid();

	while (i < argc) {
		if (!strcmp(argv[i], "--pid")) {
			if (i + 1 >= argc || !parse_pid(argv[i + 1], target)) {
				fprintf(stderr, "用法: %s --pid <pid> <命令> ...\n",
					argv[0]);
				return 2;
			}
			i += 2;
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0]);
			return 0;
		} else {
			break;
		}
	}
	if (i >= argc) {
		usage(argv[0]);
		return 2;
	}

	const char *cmd = argv[i++];
	int sub_argc = argc - i + 1;
	char **sub_argv = argv + i - 1;

	if (!strcmp(cmd, "help") || !strcmp(cmd, "--help")) {
		usage(argv[0]);
		return 0;
	}
	if (!strcmp(cmd, "shared-demo"))
		return cmd_shared_demo(sub_argc, sub_argv);

	g_target = target;

	c_QM qm;
	if (!qm.ok()) {
		const int e = errno;
		fprintf(stderr, "[-] 驱动通道不可用: %s (errno=%d)。"
			"请确认已 root、模块已加载，或使用 shared-demo。\n",
			strerror(e), e);
		return 1;
	}

	if (!strcmp(cmd, "probe")) return cmd_probe(qm);
	if (!strcmp(cmd, "info")) return cmd_info(qm);
	if (!strcmp(cmd, "diag")) return cmd_diag(qm);
	if (!strcmp(cmd, "stats")) return cmd_stats(qm);
	if (!strcmp(cmd, "paras")) return cmd_paras(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "session")) return cmd_session(qm);
	if (!strcmp(cmd, "unbind")) return cmd_unbind(qm);
	if (!strcmp(cmd, "mode")) return cmd_mode(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "read")) return cmd_read(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "write")) return cmd_write(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "batch")) return cmd_batch(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "module-base"))
		return cmd_module_base(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "hide-file"))
		return cmd_hide_file(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "hide-process"))
		return cmd_hide_process(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "unhide-all"))
		return cmd_unhide_all(qm);
	if (!strcmp(cmd, "kgsl-hide"))
		return cmd_kgsl_hide(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "kgsl-hook"))
		return cmd_kgsl_hook(qm);
	if (!strcmp(cmd, "hide-mask"))
		return cmd_hide_mask(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "ace")) return cmd_ace(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "module-hide")) return cmd_module_hide(qm);
	if (!strcmp(cmd, "module-show")) return cmd_module_show(qm);
	if (!strcmp(cmd, "module-state")) return cmd_module_state(qm);
	if (!strcmp(cmd, "share")) return cmd_share(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "pagehook"))
		return cmd_pagehook(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "clonebp"))
		return cmd_clonebp(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "pt")) return cmd_pt(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "etm")) return cmd_etm(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "ghost")) return cmd_ghost(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "ipibp"))
		return cmd_ipibp(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "uxn")) return cmd_uxn(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "touch")) return cmd_touch(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "vinput"))
		return cmd_vinput(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "gyro")) return cmd_gyro(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "udp")) return cmd_udp(sub_argc, sub_argv, qm);
	if (!strcmp(cmd, "selftest")) return cmd_selftest(qm);

	fprintf(stderr, "未知命令: %s\n", cmd);
	usage(argv[0]);
	return 2;
}
