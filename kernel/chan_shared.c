#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/version.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif

#include "chan_shared.h"

/* 5.8 以前 mmap_read_lock() 还不存在，只有 mm->mmap_sem */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define QM_MMAP_RD_LOCK(mm)   mmap_read_lock(mm)
#define QM_MMAP_RD_UNLOCK(mm) mmap_read_unlock(mm)
#else
#define QM_MMAP_RD_LOCK(mm)   down_read(&(mm)->mmap_sem)
#define QM_MMAP_RD_UNLOCK(mm) up_read(&(mm)->mmap_sem)
#endif
#include "comm.h"
extern int hide_process(pid_t pid);
#include "memory.h"
#include "sym.h"

/*
 * 共享页 pin：先按目标 VMA/PTE 检查，必要时用 handle_mm_fault() 完成
 * 私有可写映射的 COW，再通过 PTE 取 page + get_page()。不使用
 * get_user_pages_remote()，避免反作弊内核侧对 GUP 的监控。
 */
static int chan_pin_page(struct mm_struct *mm, unsigned long va,
			 struct page **page)
{
	struct vm_area_struct *vma;
	struct page *p;
	u64 pte;
	int err;

	vma = QM_find_vma(mm, va);
	if (!vma || va < vma->vm_start || va >= vma->vm_end)
		return -EFAULT;
	if (!(vma->vm_flags & VM_WRITE))
		return -EFAULT;
	pte = QM_pte_read_cached(mm, va, &err);
	if (err || !pte || !(pte & 1))
		return -EFAULT;
	if (!pte_write(__pte(pte)) && !(vma->vm_flags & VM_SHARED)) {
		unsigned int ret;

		if (in_atomic() || irqs_disabled())
			return -EFAULT;
		ret = QM_handle_mm_fault(vma, va,
					 FAULT_FLAG_WRITE | FAULT_FLAG_REMOTE, NULL);
		if (ret & VM_FAULT_ERROR)
			return -EFAULT;
		QM_tr_cache_purge();
		pte = QM_pte_read_cached(mm, va, &err);
		if (err || !pte || !(pte & 1))
			return -EFAULT;
	}
	p = pfn_to_page(pte_pfn(__pte(pte)));
	if (!p || PageCompound(p))
		return -EFAULT;
	get_page(p);
	*page = p;
	return 0;
}

static void chan_unpin_page(struct page *page)
{
	if (page)
		put_page(page);
}

/* 参考实现的进程名约定；可用参数改成自己的 */
static char g_comm[TASK_COMM_LEN] = "WD";
module_param_string(chan_comm, g_comm, sizeof(g_comm), 0644);
MODULE_PARM_DESC(chan_comm, "共享页通道的客户端进程名（默认 LS）");

static unsigned long g_page_va = 0x2025827000UL;
module_param_named(chan_page_va, g_page_va, ulong, 0644);
MODULE_PARM_DESC(chan_page_va, "用户态请求页的固定地址（默认 0x2025827000）");

static struct task_struct *g_conn_task;
static struct task_struct *g_disp_task;
static struct task_struct *g_proc;        /* 已连接的客户端 */
static struct mm_struct  *g_mm;
static struct page	   *g_page;
static struct QM_chan_req *g_req;       /* 内核侧映射 */
static int g_stop;
static int g_disconnect;                  /* 客户端请求断开（只断本连接，不停线程） */
/*
 * 串行化“调度线程正在处理请求”和“连接线程 detach”。
 * 旧代码里 detach 会直接 put_page，而调度线程可能还在那一页上自旋/回写，
 * 于是对已归还的页做原子读写 → 随机崩核。用一把互斥锁把两者隔开。
 */
static DEFINE_MUTEX(g_chan_ops_lock);

static inline int comm_match(const char *comm)
{
	return g_comm[0] && !strncmp(comm, g_comm, strlen(g_comm));
}

static int chan_attach(struct task_struct *task)
{
	struct mm_struct *mm = get_task_mm(task);
	struct page *page = NULL;
	struct QM_chan_req *req;
	int r;

	if (!mm) {
		return -EINVAL;
	}

	QM_MMAP_RD_LOCK(mm);
	r = chan_pin_page(mm, g_page_va, &page);
	QM_MMAP_RD_UNLOCK(mm);
	if (r) {
		mmput(mm);
		return r;
	}

	req = (struct QM_chan_req *)(uintptr_t)page_address(page);
	/* 首次连接清一次控制区，避免残留请求；发布前完成，不能被分发线程看到 */
	memset((void *)req, 0, sizeof(*req));

	mutex_lock(&g_chan_ops_lock);
	if (g_proc) {
		mutex_unlock(&g_chan_ops_lock);
		chan_unpin_page(page);
		mmput(mm);
		return -EBUSY;
	}
	get_task_struct(task);
	g_mm = mm;
	g_page = page;
	g_proc = task;
	g_req = req;
	mutex_unlock(&g_chan_ops_lock);

	pr_info("QM-chan: 已连接 %s (tgid=%d) page=%px va=%lx\n",
		g_comm, task->tgid, req, g_page_va);
	return 0;
}

static void chan_detach(void)
{
	struct task_struct *t;
	struct mm_struct *mm;
	struct page *pg;

	/* 先摘掉引用再释放：持有 g_chan_ops_lock 时调度线程不可能正在用这一页 */
	mutex_lock(&g_chan_ops_lock);
	t = g_proc;
	g_proc = NULL;
	mm = g_mm;
	g_mm = NULL;
	pg = g_page;
	g_page = NULL;
	g_req = NULL;
	mutex_unlock(&g_chan_ops_lock);

	if (t)
		put_task_struct(t);
	if (pg)
		chan_unpin_page(pg);
	if (mm)
		mmput(mm);
}

/* 读取当前连接者并带回一份 task 引用，避免与 detach 并发时悬空。 */
static struct task_struct *chan_get_conn_task(void)
{
	struct task_struct *t;

	mutex_lock(&g_chan_ops_lock);
	t = g_proc;
	if (t)
		get_task_struct(t);
	mutex_unlock(&g_chan_ops_lock);
	return t;
}

/* ---------------- 请求处理 ---------------- */
static long chan_do_vmem(struct QM_chan_req *q, int write)
{
	struct mm_struct *mm = g_mm;
	unsigned long left = q->rw.size;
	u64 ua = q->rw.addr, ub = q->rw.buf;
	int done = 0;

	if (!left || left > (64UL << 20))
		return -EINVAL;
	if (!mm)
		return -ENODEV;

	while (left) {
		u8 tmp[256];
		size_t n = left > sizeof(tmp) ? sizeof(tmp) : left;
		bool ok;

		if (write) {
			if (copy_from_user(tmp, (void __user *)(uintptr_t)ub, n))
				break;
			ok = QM_write_process_va(mm, ua, tmp, n);
		} else {
			ok = QM_read_process_va(mm, ua, tmp, n);
			if (ok && copy_to_user((void __user *)(uintptr_t)ub, tmp, n))
				ok = false;
		}
		if (!ok)
			break;
		ua += n; ub += n; left -= n; done += n;
	}
	return done ? done : -EFAULT;
}

static void chan_handle(struct QM_chan_req *q)
{
	long ret = -EINVAL;

	switch (q->op) {
	case WREQ_VMEM_READ:
		ret = chan_do_vmem(q, 0);
		break;
	case WREQ_VMEM_WRITE:
		ret = chan_do_vmem(q, 1);
		break;
	case WREQ_VMEM_INFO:
		ret = QM_dispatch_ioctl(OP_MODULE_BASE, (unsigned long)q->arg0);
		break;
	case WREQ_IOCTL_OP:
		ret = QM_dispatch_ioctl((unsigned int)q->arg0,
					  (unsigned long)q->arg1);
		break;
	case WREQ_EXIT:
		/*
		 * 只标记“本连接断开”，不要 g_stop = 1：
		 * 那会让两个内核线程永久退出，之后所有客户端都连不上，
		 * 只能 rmmod + insmod 才能恢复（表现为通道一次性死亡）。
		 */
		WRITE_ONCE(g_disconnect, 1);
		ret = 0;
		break;
	default:
		break;
	}
	q->status = (int)ret;
}

/* ---------------- 连接线程 ---------------- */
static int chan_conn_fn(void *unused)
{
	while (!kthread_should_stop() && !READ_ONCE(g_stop)) {
		pid_t cand[8];
		int i, n;
		struct task_struct *t;
		struct mm_struct *mm;

		if (READ_ONCE(g_disconnect)) {
			WRITE_ONCE(g_disconnect, 0);
			pr_info("QM-chan: 客户端请求断开\n");
			chan_detach();
			continue;
		}
		t = chan_get_conn_task();
		if (t) {
			/*
			 * 客户端存活判定：-9 之后 PF_EXITING 只会挂很短时间，
			 * 只看它会漏；同时看 pid_alive 与 mm，任一失效就断开，
			 * 这样新客户端能立刻接上（旧代码最长要等 500ms 且可能永远接不上）。
			 */
			if (!pid_alive(t) || (READ_ONCE(t->flags) & PF_EXITING)) {
				put_task_struct(t);
				pr_info("QM-chan: 客户端退出，断开\n");
				chan_detach();
				continue;
			}
			mm = get_task_mm(t);
			put_task_struct(t);
			if (!mm) {
				pr_info("QM-chan: 客户端 mm 已退出，断开\n");
				chan_detach();
				continue;
			}
			mmput(mm);
			msleep(500);
			continue;
		}
		/*
		 * 先只收集 tgid，再按 tgid 重新取 task：
		 * 旧代码在 for_each_process 里 put_task_struct 后还把 t 当迭代游标，
		 * 中间又重开一个 RCU 临界区，那个 task_struct 可能已被释放 → UAF。
		 */
		n = 0;
		rcu_read_lock();
		for_each_process(t) {
			if (n >= (int)ARRAY_SIZE(cand))
				break;
			if (!comm_match(t->comm))
				continue;
			cand[n++] = t->tgid;
		}
		rcu_read_unlock();
		for (i = 0; i < n; i++) {
			struct pid *pid = QM_find_get_pid(cand[i]);

			if (!pid)
				continue;
			t = get_pid_task(pid, PIDTYPE_PID);
			put_pid(pid);
			if (!t)
				continue;
			if (chan_attach(t) == 0) {
				put_task_struct(t);
				break;      /* 连上一个就够，别覆盖已连接的引用 */
			}
			pr_info("QM-chan: 连接 %s 失败\n", g_comm);
			put_task_struct(t);
		}
		msleep(200);
	}
	return 0;
}

/* ---------------- 调度线程 ---------------- */
static int chan_disp_fn(void *unused)
{
	unsigned int idle = 0;

	while (!kthread_should_stop() && !READ_ONCE(g_stop)) {
		struct QM_chan_req *q;
		struct mm_struct *mm;
		int used_mm = 0;

		/*
		 * 连空闲轮询也必须在 g_chan_ops_lock 下读取：detach 会在这把锁
		 * 下 put_page 并把 g_req 置空，裸读 q->kernel 可能踩到已归还页。
		 */
		mutex_lock(&g_chan_ops_lock);
		q = g_req;
		mm = g_mm;
		if (!q) {
			mutex_unlock(&g_chan_ops_lock);
			msleep(50);
			continue;
		}
		if (!__atomic_load_n(&q->kernel, __ATOMIC_ACQUIRE)) {
			mutex_unlock(&g_chan_ops_lock);
			if (++idle > 4000) {
				idle = 0;
				/* wfe 让核进入低功耗等待，用户态 sev 可立即唤醒 */
				asm volatile("wfe" ::: "memory");
				cond_resched();
			} else {
				cpu_relax();
			}
			continue;
		}
		idle = 0;
		__atomic_store_n(&q->kernel, 0, __ATOMIC_RELAXED);
		if (!mm) {
			q->status = -ENODEV;
		} else if (QM_kthread_use_mm(mm) != 0) {
			q->status = -ENOSYS;
		} else {
			used_mm = 1;
			chan_handle(q);
		}
		if (used_mm)
			QM_kthread_unuse_mm(mm);
		__atomic_store_n(&q->user, 1, __ATOMIC_RELEASE);
		/* 通知可能在 wfe 里等待的用户态（对应 sev 指令） */
		asm volatile("sev" ::: "memory");
		mutex_unlock(&g_chan_ops_lock);
	}
	return 0;
}

int QM_chan_shared_start(void)
{
	if (g_disp_task)
		return 0;

	WRITE_ONCE(g_stop, 0);

	/* 线程名伪装成内核既有的名字，避免被枚举发现 */
	g_conn_task = kthread_run(chan_conn_fn, NULL, "ext4-rsv-conver");
	if (IS_ERR(g_conn_task)) {
		int r = PTR_ERR(g_conn_task);

		g_conn_task = NULL;
		return r;
	}
	g_disp_task = kthread_run(chan_disp_fn, NULL, "ext4-rsv-conver");
	if (IS_ERR(g_disp_task)) {
		int r = PTR_ERR(g_disp_task);

		g_disp_task = NULL;
		kthread_stop(g_conn_task);
		g_conn_task = NULL;
		return r;
	}
	/* 把两个内核线程从 pid 列表里藏掉（失败不影响通道） */
	if (hide_process(g_conn_task->pid) != 0)
		pr_info("QM-chan: 隐藏连接线程失败\n");
	if (hide_process(g_disp_task->pid) != 0)
		pr_info("QM-chan: 隐藏调度线程失败\n");
	pr_info("QM-chan: 共享页通道就绪 (va=0x%lx comm=%s)\n", g_page_va, g_comm);
	return 0;
}

void QM_chan_shared_stop(void)
{
	WRITE_ONCE(g_stop, 1);
	if (g_disp_task) {
		kthread_stop(g_disp_task);
		g_disp_task = NULL;
	}
	if (g_conn_task) {
		kthread_stop(g_conn_task);
		g_conn_task = NULL;
	}
	chan_detach();
}

int QM_chan_shared_state(void)
{
	return g_req ? 2 : (g_disp_task ? 1 : 0);
}

void QM_chan_shared_info(struct QM_chan_info *out)
{
	struct task_struct *t;

	if (!out)
		return;
	t = chan_get_conn_task();
	out->page_va = g_page_va;
	out->tgid = t ? t->tgid : -1;
	if (t)
		put_task_struct(t);
	out->alive = QM_chan_shared_state();
}
