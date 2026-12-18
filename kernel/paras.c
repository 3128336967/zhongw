#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/sched.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/version.h>
#include <linux/syscalls.h>
#include <linux/slab.h>
#include "comm.h"
#include "paras.h"
#include "comm.h"
#include "compat.h"
#include "resolve.h"
#include "sym.h"
extern bool g_QM_unloading;

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
typedef int (*qm_task_work_add_t)(struct task_struct *,
				  struct callback_head *,
				  enum task_work_notify_mode);
#else
typedef int (*qm_task_work_add_t)(struct task_struct *,
				  struct callback_head *, bool);
#endif
static qm_task_work_add_t qm_task_work_add_ptr;

static void qm_task_work_resolve(void)
{
	if (!qm_task_work_add_ptr)
		qm_task_work_add_ptr = (qm_task_work_add_t)
			QM_resolve_sym("task_work_add");
}

static int qm_task_work_add(struct task_struct *task, struct callback_head *work)
{
	if (!qm_task_work_add_ptr)
		return -ENOENT;
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
	return qm_task_work_add_ptr(task, work, TWA_RESUME);
#else
	return qm_task_work_add_ptr(task, work, false);
#endif
}
struct paras_hdr {
	u8  m[4];
	u32 seq;
	u32 op;
	u64 arg;
	u32 sum;
} __packed;
#define PARAS_HDR_LEN 24
#define PM0  ((u8)((0x57u ^ 0x00u) & 0xFFu))
#define PM1  ((u8)((0x44u ^ 0x01u) & 0xFEu) | 1u)
#define PM2  ((u8)(0x4Eu + 0x00u))
#define PM3  ((u8)((0x53u << 0) & 0xFFu))
static inline bool paras_magic_ok(const struct paras_hdr *h)
{
	return h->m[0] == PM0 && h->m[1] == PM1 &&
	       h->m[2] == PM2 && h->m[3] == PM3;
}
static inline u32 paras_sum(const struct paras_hdr *h)
{
	return (u32)h->seq * 0x9E3779B1u ^ (u32)h->op ^
	       (u32)(h->arg >> 32) ^ (u32)h->arg;
}
struct paras_slot {
	struct task_struct *task;
	long result;
	u32  seq;
	u64  stamp;
};
#define PARAS_SLOTS 32
static struct paras_slot g_paras_slots[PARAS_SLOTS];
static DEFINE_SPINLOCK(g_paras_lock);
static void paras_store_result(u32 seq, long result)
{
	unsigned long flags;
	int i, victim = 0;
	spin_lock_irqsave(&g_paras_lock, flags);
	for (i = 0; i < PARAS_SLOTS; i++) {
		if (g_paras_slots[i].task == current) {
			g_paras_slots[i].result = result;
			g_paras_slots[i].seq = seq;
			g_paras_slots[i].stamp = jiffies;
			goto out;
		}
		if (g_paras_slots[i].stamp < g_paras_slots[victim].stamp)
			victim = i;
	}
	g_paras_slots[victim].task = current;
	g_paras_slots[victim].result = result;
	g_paras_slots[victim].seq = seq;
	g_paras_slots[victim].stamp = jiffies;
out:
	spin_unlock_irqrestore(&g_paras_lock, flags);
}
static bool paras_take_result(u32 *seq, long *result)
{
	unsigned long flags;
	bool ok = false;
	int i;
	spin_lock_irqsave(&g_paras_lock, flags);
	for (i = 0; i < PARAS_SLOTS; i++) {
		if (g_paras_slots[i].task == current) {
			*seq = g_paras_slots[i].seq;
			*result = g_paras_slots[i].result;
			g_paras_slots[i].task = NULL;
			ok = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_paras_lock, flags);
	return ok;
}
void paras_forget_task(struct task_struct *t)
{
	unsigned long flags;
	int i;
	if (!t)
		return;
	spin_lock_irqsave(&g_paras_lock, flags);
	for (i = 0; i < PARAS_SLOTS; i++)
		if (g_paras_slots[i].task == t)
			g_paras_slots[i].task = NULL;
	spin_unlock_irqrestore(&g_paras_lock, flags);
}
struct paras_cpu {
	int depth;
	u64 hits;
	u64 reqs;
	u64 bad;
	u64 noctx;
};
static struct paras_cpu paras_cpu_state[NR_CPUS];
#define paras_slot() (&paras_cpu_state[raw_smp_processor_id()])
static char g_paras_host[24] = "off";
static int  g_paras_host_id;
static u64  g_paras_reqs, g_paras_bad;
static int paras_nreg(void);
int paras_host_id(void) { return g_paras_host_id; }
const char *paras_host_name(void) { return g_paras_host; }
int paras_hooks(void) { return paras_nreg(); }
void paras_stats(u64 *reqs, u64 *bad)
{
	if (reqs) *reqs = g_paras_reqs;
	if (bad)  *bad = g_paras_bad;
}
static noinline int paras_try(void __user *buf, unsigned long len)
{
	struct paras_cpu *c = paras_slot();
	struct paras_hdr h;
	long ret;
	int rc;

	if (!buf || len < PARAS_HDR_LEN)
		return 0;
	if (READ_ONCE(g_QM_unloading))
		return 0;
	if (c->depth)
		return 0;
	if (copy_from_user(&h, buf, sizeof(h)))
		return 0;
	if (!paras_magic_ok(&h)) {
		c->bad++;
		return 0;
	}
	if (h.sum != paras_sum(&h)) {
		c->bad++;
		g_paras_bad++;
		return 0;
	}
	c->depth++;
	c->hits++;
	c->reqs++;
	g_paras_reqs++;
	ret = QM_dispatch_ioctl(h.op, (unsigned long)h.arg);
	paras_store_result(h.seq, ret);
	{
		struct paras_hdr r = h;
		r.seq = h.seq;
		r.arg = (u64)ret;
		r.sum = paras_sum(&r);
		rc = copy_to_user(buf, &r, sizeof(r));
	}
	c->depth--;
	if (rc) {
		pr_warn_ratelimited("[QM-paras] paras_try reply copy_to_user failed\n");
		return 0;
	}
	return 1;
}
static struct pt_regs *paras_uregs(struct pt_regs *regs)
{
	struct pt_regs *ur = (struct pt_regs *)regs->regs[0];
	if (!ur || !user_mode(ur))
		return NULL;
	return ur;
}

struct qm_paras_tw {
	struct callback_head cb;
	void __user *buf;
	unsigned long len;
};

static void qm_paras_tw_fn(struct callback_head *cb)
{
	struct qm_paras_tw *tw = container_of(cb, struct qm_paras_tw, cb);

	if (tw->buf)
		(void)paras_try(tw->buf, tw->len);
	module_put(THIS_MODULE);
	kfree(tw);
}

static int paras_uring_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;

	save[0] = 0;
	save[1] = 0;
	if (!ur)
		return 1;
	save[0] = ur->regs[4];
	save[1] = ur->regs[5];
	return 0;
}
static int paras_uring_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;
	struct qm_paras_tw *tw;

	(void)regs;
	if (!save[0] || save[1] < PARAS_HDR_LEN)
		return 0;
	tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return 0;
	tw->buf = (void __user *)(uintptr_t)save[0];
	tw->len = (unsigned long)save[1];
	init_task_work(&tw->cb, qm_paras_tw_fn);
	if (!try_module_get(THIS_MODULE)) {
		kfree(tw);
		return 0;
	}
	if (qm_task_work_add(current, &tw->cb)) {
		module_put(THIS_MODULE);
		kfree(tw);
		return 0;
	}
	return 0;
}
static struct kretprobe paras_uring_krp = {
	.kp.symbol_name = "__arm64_sys_io_uring_enter",
	.entry_handler = paras_uring_entry,
	.handler = paras_uring_ret,
	.data_size = 2 * sizeof(u64),
	.maxactive = 32,
};
#define PARAS_REG_MAX 5
static int paras_reg[PARAS_REG_MAX];
static int paras_reg_any(int idx, struct kretprobe *krp,
			 const char *const *syms, int nsyms,
			 kretprobe_handler_t ent,
			 kretprobe_handler_t h, const char *what)
{
	int i;
	for (i = 0; i < nsyms; i++) {
		int r;
		memset(krp, 0, sizeof(*krp));
		krp->kp.symbol_name = syms[i];
		krp->entry_handler = ent;
		krp->handler = h;
		krp->data_size = 2 * sizeof(u64);
		krp->maxactive = 32;
		r = QM_register_kretprobe(krp);
		if (r == 0) {
			paras_reg[idx] = 1;
			pr_info("[QM-paras] %s ok (符号 %s)\n", what, syms[i]);
			return 0;
		}
		krp->kp.addr = NULL;
		pr_info("[QM-paras] %s 挂 %s 失败 %d\n", what, syms[i], r);
	}
	return -ENOENT;
}
static int paras_nreg(void)
{
	int i, n = 0;
	for (i = 0; i < PARAS_REG_MAX; i++)
		n += paras_reg[i] ? 1 : 0;
	return n;
}
static const char *const syms_uring[] = {
	"__arm64_sys_io_uring_enter", "__se_sys_io_uring_enter",
};
static int paras_reg_uring(void)
{
	paras_reg_any(4, &paras_uring_krp, syms_uring,
		      ARRAY_SIZE(syms_uring), paras_uring_entry,
		      paras_uring_ret, "io_uring_enter");
	return paras_reg[4] ? 1 : 0;
}
int paras_init(const char *host)
{
	qm_task_work_resolve();
	if (!host || !host[0] || !strncmp(host, "off", 3)) {
		strscpy(g_paras_host, "off", sizeof(g_paras_host));
		g_paras_host_id = 0;
		return 0;
	}
	if (strncmp(host, "uring", 5) && strncmp(host, "all", 3)) {
		pr_warn("[QM-paras] 只保留 io_uring 载体, host=%s 已不再支持, 改用 uring\n",
			host);
	}
	g_paras_host_id = 4;
	strscpy(g_paras_host, "uring", sizeof(g_paras_host));
	paras_reg_uring();
	if (paras_nreg() == 0) {
		pr_err("[QM-paras] io_uring_enter 挂不上, 寄生通道不可用\n");
		g_paras_host_id = 0;
		strscpy(g_paras_host, "off", sizeof(g_paras_host));
		return -ENOENT;
	}
	pr_info("[QM-paras] uring 载体就绪\n");
	return 0;
}
void paras_exit(void)
{
	if (paras_reg[4]) { QM_unregister_kretprobe(&paras_uring_krp); paras_uring_krp.kp.addr = NULL; paras_reg[4] = 0; }
	strscpy(g_paras_host, "off", sizeof(g_paras_host));
}
