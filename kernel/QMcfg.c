#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include "QMcfg.h"
#include "ace.h"
#include "kgsl.h"
extern int hide_file(const char *path);
extern int hide_file_untrusted(const char *path);
extern int hide_process(pid_t pid);
static bool cfg_hide_driver = true;
static bool cfg_hide_pid = true;
static bool cfg_hide_gpu = true;
static bool cfg_oppo_backdoor = true;
static bool cfg_force_load = true;
/*
 * 运行时绑定隐藏开关：bit0=进程隐藏，bit1=GPU 隐藏。
 * 模块参数 hide_pid/hide_gpu 是只读的；工具需要在模块隐藏（sysfs 不存在）
 * 时也能关闭“绑定目标后隐藏游戏自己”，因此通过 OP_HIDE_MASK 单独控制。
 * 默认仍为 3，保持原有行为。
 */
static unsigned int cfg_bind_hide_mask = 3;
static char *cfg_oppo_procs = "oplus_mem,oplus_nvme,oplus_health,oplus_vooc,"
			      "hmbird_pid,hmbird_tgid,hbp_pid,onepower,"
			      "inte_ko,inte_systbl,inte_status";
module_param_named(hide_driver, cfg_hide_driver, bool, 0444);
module_param_named(hide_pid, cfg_hide_pid, bool, 0444);
module_param_named(hide_gpu, cfg_hide_gpu, bool, 0444);
module_param_named(oppo_backdoor, cfg_oppo_backdoor, bool, 0444);
module_param_named(force_load, cfg_force_load, bool, 0444);
module_param_named(oppo_procs, cfg_oppo_procs, charp, 0444);
static bool  g_gpu_hooked;
static pid_t g_bound_tgid;
bool QMcfg_hide_driver_on(void)
{
	return cfg_hide_driver;
}
void QMcfg_set_hide_mask(unsigned int mask)
{
	cfg_bind_hide_mask = mask & 3u;
}
unsigned int QMcfg_get_hide_mask(void)
{
	return cfg_bind_hide_mask;
}
static const char *const g_QM_keep_pids[] = {
	"system_server", "zygote", "zygote64", "surfaceflinger", "installd",
	"servicemanager", "vold", "netd", "fingerprintd", "idmap2d",
	"android.hardware.biometrics.fingerprint", "sensors", "sensorservice",
	"vendor.qti.hardware.display", "oplus.sensor",
};
static const char *QMcfg_pid_comm(pid_t tgid)
{
	struct task_struct *t;
	const char *c = "?";
	rcu_read_lock();
	t = pid_task(find_vpid(tgid), PIDTYPE_PID);
	if (t)
		c = t->comm;
	rcu_read_unlock();
	return c;
}
static bool QMcfg_pid_protected(pid_t tgid)
{
	struct task_struct *t;
	bool hit = false;
	unsigned int i;
	rcu_read_lock();
	t = pid_task(find_vpid(tgid), PIDTYPE_PID);
	if (t) {
		for (i = 0; i < ARRAY_SIZE(g_QM_keep_pids); i++) {
			if (!strcmp(t->comm, g_QM_keep_pids[i])) {
				hit = true;
				break;
			}
		}
	}
	rcu_read_unlock();
	return hit;
}
void QMcfg_bind_pid(pid_t tgid)
{
	int ret;
	if (tgid <= 1)
		return;
	if (tgid == task_tgid_vnr(current)) {
		if (tgid != g_bound_tgid)
			pr_info("[QM-cfg] tgid=%d 是刷入器自己, 跳过隐藏\n", tgid);
		g_bound_tgid = tgid;
		return;
	}
	if (tgid == g_bound_tgid)
		return;
	if (QMcfg_pid_protected(tgid)) {
		if (tgid != g_bound_tgid)
			pr_warn("[QM-cfg] tgid=%d(%s) 是系统关键进程, 只绑定不隐藏\n",
				tgid, QMcfg_pid_comm(tgid));
		g_bound_tgid = tgid;
		ace_set_pid((u32)tgid);
		return;
	}
	g_bound_tgid = tgid;
	ret = ace_set_pid((u32)tgid);
	pr_info("[QM-cfg] bind tgid=%d ace=%d\n", tgid, ret);
	if (cfg_hide_pid && (cfg_bind_hide_mask & 1u)) {
		ret = hide_process(tgid);
		pr_info("[QM-cfg] hide_process(%d)=%d\n", tgid, ret);
	}
	if (cfg_hide_gpu && (cfg_bind_hide_mask & 2u)) {
		if (!g_gpu_hooked) {
			ret = kgsl_hook_install();
			g_gpu_hooked = (ret == 0);
			pr_info("[QM-cfg] kgsl_hook_install=%d\n", ret);
		}
		if (g_gpu_hooked) {
			ret = kgsl_hide_pid(tgid);
			pr_info("[QM-cfg] kgsl_hide_pid(%d)=%d\n", tgid, ret);
		}
	}
}
static void QMcfg_hide_oppo_procs(void)
{
	char *buf, *p, *tok;
	int cnt = 0;
	if (!cfg_oppo_backdoor || !cfg_oppo_procs || !cfg_oppo_procs[0])
		return;
	buf = kstrdup(cfg_oppo_procs, GFP_KERNEL);
	if (!buf) {
		pr_warn("[QM-cfg] oppo proc 名单分配失败\n");
		return;
	}
	p = buf;
	while ((tok = strsep(&p, ",")) != NULL) {
		char path[128];
		int n;
		while (*tok == ' ' || *tok == '\t')
			tok++;
		if (!tok[0])
			continue;
		n = snprintf(path, sizeof(path), "/proc/%s", tok);
		if (n <= 0 || n >= (int)sizeof(path))
			continue;
		if (hide_file_untrusted(path) == 0)
			cnt++;
	}
	kfree(buf);
	pr_info("[QM-cfg] oppo proc 后门已抹掉 %d 项\n", cnt);
}
int QMcfg_init(void)
{
	pr_info("[QM-cfg] hide_driver=%d hide_pid=%d hide_gpu=%d "
		"oppo_backdoor=%d force_load=%d bind_hide_mask=%u\n",
		(int)cfg_hide_driver, (int)cfg_hide_pid, (int)cfg_hide_gpu,
		(int)cfg_oppo_backdoor, (int)cfg_force_load, cfg_bind_hide_mask);
	QMcfg_hide_oppo_procs();
	return 0;
}
void QMcfg_exit(void)
{
	g_bound_tgid = 0;
}

void QMcfg_forget_pid(pid_t tgid)
{
	if (tgid > 0 && g_bound_tgid == tgid)
		g_bound_tgid = 0;
}
