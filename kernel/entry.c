#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/fcntl.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <asm/page.h>
#include <asm/sysreg.h>
#include "compat.h"
#include "comm.h"
#include "ace.h"
#include "QMcfg.h"
#include "memory.h"
#include "process.h"
#include "kgsl.h"
#include "sym.h"
#include "hookch.h"
#include "chan_shared.h"
#include "ptedbg.h"
#include "etmdbg.h"
#include "ghost.h"
#include "vinput.h"
#include "ipibp.h"
#include "paras.h"
#include "clonebp.h"
#include "pagehook.h"
#include "sharemem.h"
#include "modhide.h"
#include "api.h"
#include <linux/rcupdate.h>
bool g_QM_unloading;
/*
 * 这三个诊断缓冲在多个编译单元共享，必须只有一份非弱定义。
 * 之前放在 comm.h 里用 weak 定义，编译后会生成 GOT 重定位，
 * arm64 模块加载器不支持，刷入时报 unsupported RELA relocation: 312。
 */
char g_QM_diag_cb[192] = "clonebp: uninit";
char g_QM_diag_ph[192] = "pagehook: uninit";
char g_QM_diag_sm[192] = "sharemem: uninit";
static struct driver_session *g_sess;
static bool g_empty_init;
static DEFINE_MUTEX(g_dispatch_lock);
static DEFINE_SPINLOCK(g_dispatch_gate);
static atomic_t g_dispatch_active = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_dispatch_wq);

extern int  QM_hide_reap(void);
extern void touch_release_all(void);
extern int  uxn_release_pid(pid_t pid);

/*
 * 目标进程退出后的连带清理：所有“按 pid 记死在全局状态里”的子系统都要收掉。
 * 不做这些的后果：触点永久按住、陀螺仪永久带偏移、ACE/隐藏把复用的 pid
 * 误算到新进程、uxn/ptedbg/sharemem 槽位只进不出（第 8/16 次起恒 -ENOSPC）。
 */
static void QM_target_cleanup(pid_t tgid)
{
	if (tgid <= 0)
		return;
	(void)uxn_release_pid(tgid);
	(void)QM_pt_release_tgid(tgid);
	(void)pagehook_release_tgid(tgid);
	(void)sharemem_release_owner(tgid);
	(void)hide_forget_pid(tgid);
	(void)QM_hide_reap();
	ace_clear_pid();
	touch_release_all();
	(void)ks_api_ksgyro_disable();
	ipibp_ptrace_clear_all();
	ipibp_tid_clear_all();
	(void)QM_ghost_destroy(tgid);
	kgsl_forget_pid(tgid);
	QMcfg_forget_pid(tgid);
}

/* 会话是否仍可用；目标已退出时顺手做连带清理并拆会话 */
static bool QM_sess_ok(void)
{
	if (!g_sess || !g_sess->bound)
		return false;
	if (session_revalidate(g_sess))
		return true;
	QM_target_cleanup(g_sess->tgid);
	session_reset(g_sess);
	return false;
}

int QM_diag_format(char *buf, size_t len)
{
	extern u64 g_QM_hide_hits;
	extern void paras_stats(u64 *reqs, u64 *bad);
	extern const char *paras_host_name(void);
	extern int paras_host_id(void);
	extern int paras_hooks(void);
	extern u64 g_QM_hide_calls;
	extern u64 g_QM_hide_entry;
	extern int g_QM_hide_probes;
	extern int QM_hide_mode_get(void);
	extern int QM_modhide_state(void);
	u64 pr = 0, pb = 0;
	paras_stats(&pr, &pb);
	return snprintf(buf, len,
			"clonebp: %s\npagehook: %s\nsharemem: %s\n"
			"hide: mode=%d probes=%d entry=%llu calls=%llu hits=%llu\n"
			"paras: host=%s(%d) hooks=%d reqs=%llu bad=%llu\n"
			"modhide: %d\n",
			g_QM_diag_cb, g_QM_diag_ph, g_QM_diag_sm,
			QM_hide_mode_get(), g_QM_hide_probes,
			g_QM_hide_entry, g_QM_hide_calls, g_QM_hide_hits,
			paras_host_name(), paras_host_id(), paras_hooks(), pr, pb,
			QM_modhide_state());
}
static int QM_diag_get(char *buf, const struct kernel_param *kp)
{
	int n;
	(void)kp;
	n = QM_diag_format(buf, PAGE_SIZE);
	if (n < 0)
		return n;
	if ((size_t)n + 64u < PAGE_SIZE)
		n += clonebp_last_error(buf + n, PAGE_SIZE - (size_t)n);
	if ((size_t)n + 64u < PAGE_SIZE)
		n += QM_xfer_last(buf + n, PAGE_SIZE - (size_t)n);
	return n;
}
static const struct kernel_param_ops QM_diag_ops = {
	.get = QM_diag_get,
};
module_param_cb(diag, &QM_diag_ops, NULL, 0444);
MODULE_PARM_DESC(diag, "最近一次 remove 的 PTE 还原诊断");
/*
 * 默认 3：默认值如果是 0，insmod 之后只做了符号解析，通道/子系统全不启动，
 * 用户态 probe 直接失败 —— 表现就是“模块加载了但连不上”。
 * 现场要最小化加载时用 init_level=0/1 显式指定。
 */
static int init_level = 3;
module_param_named(init_level, init_level, int, 0444);
MODULE_PARM_DESC(init_level,
	"初始化层级: 0=仅符号解析(最小) 1=+通道 2=+cfg/sharemem/ipibp 3=全部(默认)");

static int chan_init_mark;
module_param_named(chan_init_mark, chan_init_mark, int, 0444);
MODULE_PARM_DESC(chan_init_mark, "只读: init 执行标记（0x5A5A=driver_entry 已进入）");

static int transport = 1;
module_param(transport, int, 0644);
MODULE_PARM_DESC(transport, "1=prctl hook(默认) 0=off(仅符号解析, 不建通道)");
static char paras_host[16] = "off";
module_param_string(paras, paras_host, sizeof(paras_host), 0644);
MODULE_PARM_DESC(paras, "off|uring  (只保留 io_uring 载体)");
static long handle_batch(struct driver_session *sess, unsigned long arg, bool is_write)
{
	BATCH_REQUEST head;
	PBATCH_REQUEST req = NULL;
	size_t total;
	long ret = -EINVAL;
	if (copy_from_user(&head, (void __user *)arg, sizeof(head)) != 0)
		return -EFAULT;
	if (head.count == 0 || head.count > 1024)
		return -EINVAL;
	total = sizeof(BATCH_REQUEST) + head.count * sizeof(BATCH_ITEM);
	req = kmalloc(total, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	if (copy_from_user(req, (void __user *)arg, total) != 0) {
		ret = -EFAULT;
		goto out;
	}
	ret = is_write
		? write_process_memory_batch(sess, req)
		: read_process_memory_batch(sess, req);
out:
	kfree(req);
	return ret;
}
static long dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
	COPY_MEMORY cm;
	MODULE_BASE mb;
	MODE_REQUEST mode_req;
	char name[0x100] = {0};
	switch (cmd)
	{
	case OP_READ_MEM: case OP_WRITE_MEM:
	case OP_READ_BATCH: case OP_WRITE_BATCH:
	case OP_SET_MODE: case OP_MODULE_BASE:
	case OP_HIDE_FILE:
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		/*
		 * 目标进程被 -9 / 崩溃后，task->mm 会变 NULL。旧代码把它当
		 * 会话有效性判据，且没有任何复位路径 → 之后每个请求都是
		 * -ENOTCONN，而唯一能救的 OP_BIND 对已死目标又返回 -ESRCH，
		 * 用户态于是永久失联。这里就地拆会话并明确回 -ESRCH：
		 * 客户端重新 BIND 就自愈。
		 */
		if (!QM_sess_ok())
			return -ESRCH;
		break;
	default:
		break;
	}
	switch (cmd)
	{
	case OP_BIND:
	{
		pid_t pid = (pid_t)arg;
		if (pid <= 1)
			return -EINVAL;
		pr_info("QM: BIND pid=%d\n", pid);
		if (g_sess && g_sess->bound && g_sess->tgid != pid)
			QM_target_cleanup(g_sess->tgid);
		if (!g_sess) {
			g_sess = session_create();
			if (!g_sess)
				return -ENOMEM;
		}
		session_bind(g_sess, pid);
		if (!g_sess->bound) {
			pr_warn("QM: BIND pid=%d 失败(无 mm 或已退出)\n", pid);
			return -ESRCH;
		}
		pr_info("QM: BIND pid=%d ok\n", pid);
		QMcfg_bind_pid(pid);
		return 0;
	}
	case OP_UNBIND:
	{
		/*
		 * 只复位不 kfree：并发请求可能正持有 g_sess 指针，
		 * 在这里 free 会让它们踩到已释放内存（UAF）。
		 */
		if (g_sess) {
			if (g_sess->bound)
				QM_target_cleanup(g_sess->tgid);
			session_reset(g_sess);
		}
		return 0;
	}
	case OP_SET_MODE:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&mode_req, (void __user *)arg, sizeof(mode_req)) != 0)
			return -EFAULT;
		if (mode_req.mode > MODE_SAFE)
			return -EINVAL;
		g_sess->read_mode = mode_req.mode;
		return 0;
	}
	case OP_READ_MEM:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)) != 0)
			return -EFAULT;
		if (read_process_memory(g_sess, cm.addr, (void __user *)cm.buffer, cm.size) == false)
			return -EFAULT;
		return 0;
	}
	case OP_WRITE_MEM:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)) != 0)
			return -EFAULT;
		if (write_process_memory(g_sess, cm.addr, (const void __user *)cm.buffer, cm.size) == false)
			return -EFAULT;
		return 0;
	}
	case OP_READ_BATCH:
		if (!g_sess)
			return -ESRCH;
		return handle_batch(g_sess, arg, false);
	case OP_WRITE_BATCH:
		if (!g_sess)
			return -ESRCH;
		return handle_batch(g_sess, arg, true);
	case OP_STATS:
	{
		struct QM_map_stats st;
		QM_map_cache_get_stats(&st);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_MODULE_BASE:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&mb, (void __user *)arg, sizeof(mb)) != 0 ||
		    copy_from_user(name, (void __user *)mb.name, sizeof(name) - 1) != 0)
			return -EFAULT;
		mb.base = get_module_base(g_sess, name);
		if (copy_to_user((void __user *)arg, &mb, sizeof(mb)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_HIDE_FILE:
	{
		char hide_path[256] = {0};
		if (copy_from_user(hide_path, (void __user *)arg, sizeof(hide_path) - 1) != 0)
			return -EFAULT;
		return hide_file(hide_path);
	}
	case OP_HIDE_PROCESS:
		return hide_process((pid_t)arg);
	case OP_UNHIDE_ALL:
		return unhide_all();
	case OP_KGSL_HIDE:
		return kgsl_hide_pid((pid_t)arg);
	case OP_KGSL_HOOK:
		return kgsl_hook_install();
	case OP_CLONEBP_SET:
		return clonebp_set_pid((uint32_t)0, (const void __user *)arg);
	case OP_CLONEBP_REMOVE:
		return clonebp_remove_all(NULL);
	case OP_CLONEBP_GET_CONFIG:
	{
		CLONEBP_CONFIG cfg;
		if (clonebp_get_config(&cfg) != 0)
			return -EINVAL;
		if (copy_to_user((void __user *)arg, &cfg, sizeof(cfg)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_CLONEBP_GET_RECORDS:
	{
		CLONEBP_RECORDS_REQUEST req;
		CLONEBP_RECORD *recs;
		uint32_t cnt = 0;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!req.records || req.capacity == 0 || req.capacity > CLONEBP_RECORD_MAX)
			return -EINVAL;
		recs = kcalloc(req.capacity, sizeof(*recs), GFP_KERNEL);
		if (!recs)
			return -ENOMEM;
		if (clonebp_get_records(req.point_index, req.start_index,
					recs, req.capacity, &cnt) != 0) {
			kfree(recs);
			return -EINVAL;
		}
		if (cnt && copy_to_user((void __user *)req.records, recs,
					cnt * sizeof(*recs))) {
			kfree(recs);
			return -EFAULT;
		}
		kfree(recs);
		if (req.count_out && copy_to_user((void __user *)req.count_out,
						  &cnt, sizeof(cnt)))
			return -EFAULT;
		return 0;
	}
	case OP_CLONEBP_CLEAR_RECORDS:
		return clonebp_clear_records(NULL, (int32_t)arg);
	case OP_CLONEBP_REFRESH:
		return clonebp_refresh(NULL);
	case OP_CLONEBP_SET_RECORD:
	{
		CLONEBP_SET_RECORD_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return clonebp_set_record(req.pid, req.point_index, &req.point);
	}
	case OP_CLONEBP_DEL:
	{
		CLONEBP_SLOT_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return clonebp_del_slot(req.pid, req.slot);
	}
	case OP_CLONEBP_REARM:
	{
		CLONEBP_SLOT_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return clonebp_rearm_slot(req.pid, req.slot);
	}
	case OP_ACE_SET:
		return ace_ctrl_set((const void __user *)arg);
	case OP_ACE_QUERY:
		return ace_ctrl_query((void __user *)arg);
	case OP_PAGE_HOOK:
	{
		PAGE_HOOK_REQUEST req;
		struct mm_struct *mm;
		u8 *kbuf;
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		if (!QM_sess_ok())
			return -ESRCH;
		/* 取一份带引用的 mm：目标并发退出/换绑时不会踩到已释放的 mm */
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		if (req.action == PAGE_HOOK_REMOVE)
			{ ret = pagehook_remove(mm, req.address); QM_mmput(mm); return ret; }
		if (req.action != PAGE_HOOK_INSTALL)
			{ QM_mmput(mm); return -EINVAL; }
		if (!req.patch_buffer || !req.patch_size ||
		    req.patch_size > PAGE_HOOK_PATCH_MAX)
			{ QM_mmput(mm); return -EINVAL; }
		if (clonebp_page_armed(req.address))
			{ QM_mmput(mm); return -EBUSY; }
		kbuf = kmalloc(req.patch_size, GFP_KERNEL);
		if (!kbuf)
			{ QM_mmput(mm); return -ENOMEM; }
		if (copy_from_user(kbuf, (void __user *)req.patch_buffer,
				   req.patch_size)) {
			kfree(kbuf);
			QM_mmput(mm);
			return -EFAULT;
		}
		ret = pagehook_install(mm, g_sess->tgid, req.address,
				       kbuf, req.patch_size);
		kfree(kbuf);
		QM_mmput(mm);
		return ret;
	}
	case OP_HOOK_VIEW:
	{
		HOOK_VIEW_REQUEST req;
		struct mm_struct *mm;
		int ret;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		if (!QM_sess_ok())
			return -ESRCH;
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		ret = pagehook_set_view(mm, req.address, req.view);
		QM_mmput(mm);
		return ret;
	}
	case OP_PAGEHOOK_STAT:
	{
		PAGEHOOK_STAT st;
		pagehook_get_stat(&st);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case OP_MEM_ALLOC:
	{
		SHAREMEM_REQUEST req;
		u64 tva = 0, cva = 0, sz = 0;
		struct mm_struct *mm;
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		if (!QM_sess_ok())
			return -ESRCH;
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		ret = sharemem_alloc(mm, current->mm, g_sess->tgid,
				     req.size, req.protection, &tva, &cva, &sz);
		QM_mmput(mm);
		if (ret)
			return ret;
		req.target_address = tva;
		req.caller_address = cva;
		req.allocated_size = sz;
		if (copy_to_user((void __user *)arg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case OP_MEM_FREE:
	{
		SHAREMEM_REQUEST req;
		struct mm_struct *mm;
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		ret = sharemem_free(mm, req.target_address);
		QM_mmput(mm);
		return ret;
	}
	case OP_DIAG:
	{
		char *kbuf;
		int n;
		if (!arg)
			return -EINVAL;
		kbuf = kmalloc(QM_DIAG_MAX, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
		n = QM_diag_format(kbuf, QM_DIAG_MAX);
		if (n < 0) {
			kfree(kbuf);
			return n;
		}
		if (copy_to_user((void __user *)arg, kbuf,
				 (size_t)n + 1 > QM_DIAG_MAX
					 ? QM_DIAG_MAX : (size_t)n + 1)) {
			kfree(kbuf);
			return -EFAULT;
		}
		kfree(kbuf);
		return n;
	}
	case OP_TOUCH:
		return ks_api_touch((void __user *)arg);
	case OP_TOUCH_STATUS:
		return ks_api_touch_status((void __user *)arg);
	case OP_KSGYRO_SETUP:
		return ks_api_ksgyro_setup((void __user *)arg);
	case OP_KSGYRO_MOTION:
		return ks_api_ksgyro_motion((void __user *)arg);
	case OP_KSGYRO_GET:
		return ks_api_ksgyro_get((void __user *)arg);
	case OP_KSGYRO_DISABLE:
		return ks_api_ksgyro_disable();
	case OP_UDP_INIT:
		return ks_api_udp_init((void __user *)arg);
	case OP_UDP_READ:
		return ks_api_udp_read((void __user *)arg);
	case OP_UDP_STOP:
		return ks_api_udp_stop();
	case OP_PT_ADD: {
		PT_REQUEST r;

		if (copy_from_user(&r, (void __user *)arg, sizeof(r)) != 0)
			return -EFAULT;
		return QM_pt_add(r.tgid, r.va, r.len, r.kind);
	}
	case OP_PT_DEL: {
		PT_REQUEST r;

		if (copy_from_user(&r, (void __user *)arg, sizeof(r)) != 0)
			return -EFAULT;
		return QM_pt_del(r.tgid, r.va);
	}
	case OP_PT_CLEAR:
		QM_pt_clear();
		return 0;
	case OP_PT_QUERY: {
		PT_STAT st[QM_PT_MAX];
		int n;

		if (!arg)
			return -EINVAL;
		memset(st, 0, sizeof(st));
		n = QM_pt_query((struct QM_pt_stat *)st, QM_PT_MAX);
		if (n < 0)
			return n;
		if (n && copy_to_user((void __user *)arg, st,
				      (size_t)n * sizeof(st[0])) != 0)
			return -EFAULT;
		return n;
	}
	case OP_PT_TRACK_SET: {
		PT_TRACK_REQUEST r;

		if (copy_from_user(&r, (void __user *)arg, sizeof(r)) != 0)
			return -EFAULT;
		return QM_pt_track_set(r.tgid, r.va, r.active,
				       r.freg_mask, r.freg_val64, r.lr_delta,
				       r.post_insns);
	}
	case OP_ETM_START: {
		ETM_REQUEST q;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		return QM_etm_start(q.cpu, q.start, q.stop);
	}
	case OP_ETM_STOP:
		return QM_etm_stop();
	case OP_ETM_READ: {
		ETM_REQUEST q;
		void *kbuf;
		size_t n = 0, cap;
		int r;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		if (!q.buf || !q.cap)
			return -EINVAL;
		cap = min_t(size_t, (size_t)q.cap, (size_t)QM_ETM_IO_MAX);
		kbuf = kmalloc(cap, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
		r = QM_etm_read(kbuf, cap, &n);
		if (r) {
			kfree(kbuf);
			return r;
		}
		if (n && copy_to_user((void __user *)q.buf, kbuf, n) != 0) {
			kfree(kbuf);
			return -EFAULT;
		}
		kfree(kbuf);
		return (int)n;
	}
	case OP_ETM_STAT: {
		ETM_STAT st;

		if (!arg)
			return -EINVAL;
		memset(&st, 0, sizeof(st));
		QM_etm_stat((struct QM_etm_stat *)&st);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_GHOST_RESERVE: {
		GHOST_REQUEST q;
		u64 base = 0;
		int r;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		r = QM_ghost_reserve(q.tgid, q.size, q.near, &base);
		if (r)
			return r;
		q.base = base;
		if (copy_to_user((void __user *)arg, &q, sizeof(q)) != 0)
			return -EFAULT;
		return (int)base;
	}
	case OP_GHOST_WRITE: {
		GHOST_REQUEST q;
		u8 *kbuf;
		int r;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		if (!q.buf || !q.size || q.size > QM_GHOST_MAX_SIZE)
			return -EINVAL;
		kbuf = kmalloc((size_t)q.size, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
		if (copy_from_user(kbuf, (void __user *)q.buf, (size_t)q.size)) {
			kfree(kbuf);
			return -EFAULT;
		}
		r = QM_ghost_write(q.base, kbuf, (size_t)q.size);
		kfree(kbuf);
		return r;
	}
	case OP_GHOST_INFO: {
		GHOST_REQUEST q;
		struct QM_ghost_info gi;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		if (!q.buf)
			return -EINVAL;
		if (QM_ghost_info(q.tgid, &gi) != 0)
			return -ENOENT;
		if (copy_to_user((void __user *)(uintptr_t)q.buf, &gi,
				 sizeof(gi)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_GHOST_DESTROY: {
		GHOST_REQUEST q;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		return QM_ghost_destroy(q.tgid);
	}
	case OP_VINPUT_INIT: {
		VINPUT_REQUEST q;

		if (!arg)
			return QM_vinput_init(0);
		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		return QM_vinput_init(q.slots);
	}
	case OP_VINPUT_EVENT: {
		VINPUT_REQUEST q;

		if (copy_from_user(&q, (void __user *)arg, sizeof(q)) != 0)
			return -EFAULT;
		return QM_vinput_event(q.slot, q.x, q.y, q.touching != 0);
	}
	case OP_VINPUT_ACTIVE:
		return QM_vinput_active();
	case OP_IPIBP:
		return ipibp_control((void __user *)arg);
	case OP_UXN:
		return ks_api_uxn((void __user *)arg);
	case OP_PARAS_STATE:
	{
		PARAS_STATE st;
		memset(&st, 0, sizeof(st));
		st.host = paras_host_id();
		st.hooks = paras_hooks();
		paras_stats(&st.reqs, &st.bad);
		strscpy(st.host_name, paras_host_name(),
			sizeof(st.host_name));
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case OP_CHAN_INFO:
		return (long)QM_CHAN_INFO_MAGIC;
	case OP_HIDE_MASK:
		if (arg > 3)
			return -EINVAL;
		QMcfg_set_hide_mask((unsigned int)arg);
		return 0;
	case OP_MODULE_HIDE:
		return QM_modhide_init();
	case OP_MODULE_SHOW:
		return QM_modhide_restore();
	case OP_MODULE_STATE:
		return QM_modhide_state();
	case OP_CLONEBP_TIMING:
	{
		CLONEBP_TIMING_CONFIG in, out;
		if (copy_from_user(&in, (void __user *)arg, sizeof(in)))
			return -EFAULT;
		if (clonebp_set_timing(&in) != 0)
			return -EINVAL;
		if (clonebp_get_timing(&out) != 0)
			return -EINVAL;
		if (copy_to_user((void __user *)arg, &out, sizeof(out)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}
long QM_dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
	unsigned long flags;
	long ret;

	spin_lock_irqsave(&g_dispatch_gate, flags);
	if (READ_ONCE(g_QM_unloading) || QM_tw_blocked()) {
		spin_unlock_irqrestore(&g_dispatch_gate, flags);
		return -ENODEV;
	}
	atomic_inc(&g_dispatch_active);
	spin_unlock_irqrestore(&g_dispatch_gate, flags);

	mutex_lock(&g_dispatch_lock);
	if (READ_ONCE(g_QM_unloading) || QM_tw_blocked())
		ret = -ENODEV;
	else
		ret = dispatch_ioctl(cmd, arg);
	mutex_unlock(&g_dispatch_lock);

	if (atomic_dec_and_test(&g_dispatch_active))
		wake_up_all(&g_dispatch_wq);
	return ret;
}
static int __init driver_entry(void)
{
	int ret;

	WRITE_ONCE(chan_init_mark, 0x5A5A);
	/* init_level < 0：空 init，只验证“内核调用模块 init”这条路径本身是否可用 */
	if (init_level < 0) {
		g_empty_init = true;
		return 0;
	}
	strscpy(g_QM_diag_cb, "-", sizeof(g_QM_diag_cb));
	strscpy(g_QM_diag_ph, "-", sizeof(g_QM_diag_ph));
	strscpy(g_QM_diag_sm, "-", sizeof(g_QM_diag_sm));
	printk("[+] QM driver_entry");
	printk(KERN_INFO "QM: build by 川上富江Tomie | rev=p0fix-ioctlhook | transport=%d\n",
	       transport);
	printk(KERN_INFO "QM: layout task_struct={size=%zu mm=%zu usage=%zu pid=%zu comm=%zu} inode={size=%zu i_fop=%zu} mm_struct={size=%zu task_size=%zu}\n",
	       sizeof(struct task_struct),
	       offsetof(struct task_struct, mm),
	       offsetof(struct task_struct, usage),
	       offsetof(struct task_struct, pid),
	       offsetof(struct task_struct, comm),
	       sizeof(struct inode),
	       offsetof(struct inode, i_fop),
	       sizeof(struct mm_struct),
	       offsetof(struct mm_struct, task_size));
	printk(KERN_INFO "QM: layout2 mm_struct.pgd=%zu  (编译期值; 设备侧真值用 tools/btf_offsets.py 量)\n",
	       offsetof(struct mm_struct, pgd));
	QM_hook_stage("entry");
	ret = QM_sym_init();
	if (ret) {
		QM_hook_stage("sym-fail");
		return ret;
	}
	QM_hook_stage("sym-ok");
	/*
	 * 通道尽早建立：一旦失败就直接返回，此时还没有挂任何 kprobe/调试寄存器，
	 * 不会留下"加载失败但残留 hook"的状态（那种状态卸载时会崩/重启）。
	 */
	if (init_level >= 1 && transport == 1) {
		ret = QM_hook_install();
		QM_hook_stage("hook-returned");
		if (ret) {
			/* 通道失败不再拒绝加载：参数可读，便于现场定位 */
			printk(KERN_ERR "QM: hook 通道失败 %d (继续加载以便诊断)\n", ret);
			ret = 0;
		}
	}
	if (init_level >= 2) {
		QMcfg_init();
		sharemem_module_init();
		ipibp_init();
	}
	if (init_level >= 2)
		QM_pt_init();
	if (init_level >= 3) {
		pagehook_module_init();
		if (clonebp_module_init() != 0)
			pr_err("[QM] clonebp init failed\n");
	}
	if (transport == 0) {
		printk(KERN_INFO "QM: transport=0, 只做符号解析, 不建通道\n");
		if (init_level >= 3 && ace_init() != 0)
			pr_warn("[QM] ace init failed\n");
		return 0;
	}
	/* transport=2：共享页通道（不挂 hook，不依赖 CFI） */
	if (init_level >= 1 && transport == 2) {
		if (QM_chan_shared_start() == 0)
			QM_hook_stage("shared-chan-ok");
	}
	if (init_level >= 2 && paras_host[0] && strcmp(paras_host, "off"))
		paras_init(paras_host);
	printk(KERN_INFO "QM: hook engine=%s state=%d strict=%d\n",
	       QM_hook_engine(), QM_hook_state(), 0);
	if (init_level >= 3) {
		(void)QM_etm_init();
		ks_api_init();
		if (ace_init() != 0)
			pr_warn("[QM] ace init failed\n");
		/*
		 * 只有在“确实存在用户态入口”时才隐藏自己。
		 * 否则模块被摘出 modules 链表后：rmmod 按名字找不到（ENODEV）、
		 * OP_MODULE_SHOW 也进不来 → 模块永远下不掉，只能重启。
		 */
		{
			int live = QM_hook_state() ||
				   QM_chan_shared_state() ||
				   paras_hooks();

			/*
			 * 即使不隐藏模块，只要存在 ioctl/paras 通道，就挂上
			 * delete_module 入口的 kprobe：卸载前它会取消挂起的
			 * task_work，避免在途请求把模块引用固定住。
			 */
			if (transport != 0 && live)
				(void)QM_modhide_watch_rmmod();

			if (QMcfg_hide_driver_on()) {
				if (transport != 0 && live) {
					if (QM_modhide_init() != 0)
						pr_warn("[QM] 模块隐藏跳过(rmmod 兜底不可用)\n");
				} else {
					pr_warn("[QM] 没有可用的用户态入口, 跳过模块隐藏"
						"(否则 rmmod 将不可用); 需要隐藏请加 modhide 显式打开\n");
				}
			}
		}
	}
printk(KERN_INFO "QM: init 完成 level=%d\n", init_level);
	return 0;
}
static void __exit driver_unload(void)
{
	unsigned long flags;

	if (g_empty_init)
		return;

	/*
	 * 卸载顺序：先掐入口 → 再停线程 → 再取消回调 → 再还原现场 → 最后收自己。
	 * 旧顺序把 QM_chan_shared_stop() 排在十几处清理之后，那两个内核线程
	 * 会在整个拆卸过程中继续把 OP_* 分发进已经被释放的子系统，随机 panic
	 * 或卡死在 mmap_lock 上（表现为 rmmod 卡 D 状态）。
	 */
	spin_lock_irqsave(&g_dispatch_gate, flags);
	WRITE_ONCE(g_QM_unloading, true);
	spin_unlock_irqrestore(&g_dispatch_gate, flags);
	synchronize_rcu();
	/* 先等在途 dispatch 退出，再拆 paras/chan 和子系统，避免请求踩已释放状态 */
	wait_event(g_dispatch_wq, atomic_read(&g_dispatch_active) == 0);
	printk("[+] QM: unload start\n");
	QM_hook_remove();          /* 先拆 ioctl 通道：之后不会再有新请求进来 */
	printk("[+] QM: -hook\n");
	QM_hook_quiesce();         /* 等已经跳进钩子入口的在途调用退出 */
	paras_exit();
	printk("[+] QM: -paras\n");
	QM_chan_shared_stop();     /* 停共享页两个内核线程并等它们真的退出 */
	printk("[+] QM: -chan\n");
	synchronize_rcu();
	/* 入口已摘、在途 dispatch 全部退出后才能释放会话/子系统 */
	wait_event(g_dispatch_wq, atomic_read(&g_dispatch_active) == 0);
	QM_hook_quiesce();

	/* 恢复可见性：必须在任何 free 之前；仍失败则自环兜底，避免 free_module 写 LIST_POISON */
	(void)QM_modhide_restore();
	if (QM_modhide_list_hidden()) {
		pr_err("[QM] module 链表恢复失败, 用自环兜底(避免 free_module 写 LIST_POISON)\n");
		INIT_LIST_HEAD(&THIS_MODULE->list);
	}
	QM_modhide_exit();
	printk("[+] QM: -modhide\n");
	unhide_all();
	printk("[+] QM: -hide\n");
	ace_exit();
	printk("[+] QM: -ace\n");
	ipibp_exit();
	QM_etm_exit();
	(void)QM_ghost_exit_all();
	ks_api_exit();
	printk("[+] QM: -ks\n");
	kgsl_hook_remove();
	printk("[+] QM: -kgsl\n");
	QM_vinput_exit();
	QM_pt_exit();
	pagehook_module_exit();
	clonebp_module_exit();
	printk("[+] QM: -clonebp\n");
	sharemem_module_exit();
	QMcfg_exit();
	printk("[+] QM: -cfg\n");
	printk("[+] QM: wait rcu\n");
	synchronize_rcu();
	QM_map_cache_purge();
	printk("[+] QM: -maps\n");
	if (g_sess) {
		session_destroy(g_sess);
		g_sess = NULL;
	}
	QM_sym_exit();
	printk("[+] QM: unload done\n");
}
/*
 * GKI 的 cfi_init() 通过符号名定位模块 init:
 *     init = find_kallsyms_symbol_value(mod, "__cfi_jt_init_module");
 *     if (init) mod->init = *init;   // 解引用后才是函数地址
 * Ubuntu clang 生成的跳表项叫 "init_module.cfi_jt"（是代码，不是数据槽），
 * 名字与语义都对不上，于是 mod->init 恒为 NULL，模块加载成功但 init 不执行。
 * 这里补两个数据槽，内容就是 init/cleanup 的地址，名字按 Android GKI 约定。
 */
extern int init_module(void);
extern void cleanup_module(void);
/*
 * 用弱符号 + 与工具链完全一致的类型（标量 const void *）：
 *  - 5.15 等已由 LTO/CFI 生成同名强符号时，链接器取它的，不冲突
 *  - 5.10 / 5.4 等未生成时，用这个数据槽兜底
 * 符号地址处存的就是 init/cleanup 的指针，符合 cfi_init() 的
 *   init = find_symbol_value(mod, "__cfi_jt_init_module"); mod->init = *init;
 */
#if !IS_ENABLED(CONFIG_CFI_CLANG)
/*
 * 仅在未启用 CFI 的树上自己补（那些树的工具链不会生成这两个符号）。
 * 启用 CFI 的树（5.15 等）由编译器生成同名强符号，这里必须完全跳过，
 * 否则同一编译单元会报 redefinition。
 */
const void *__cfi_jt_init_module = (void *)&init_module;
const void *__cfi_jt_cleanup_module = (void *)&cleanup_module;
#endif

module_init(driver_entry);
module_exit(driver_unload);
MODULE_DESCRIPTION("QM Linux driver - kernel driver for all devices.");
MODULE_LICENSE("GPL");
MODULE_AUTHOR("枪鸣");
MODULE_AUTHOR("QM");
MODULE_VERSION("hook-ioctl");
