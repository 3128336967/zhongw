#include "sym.h"
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/io.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/cred.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/miscdevice.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
typedef pte_t (*contpte_ptep_get_fn)(pte_t *, pte_t);
static contpte_ptep_get_fn g_contpte_ptep_get = NULL;
typedef unsigned long (*arch_clear_user_fn)(void __user *, unsigned long);
static arch_clear_user_fn g_arch_clear_user = NULL;
typedef int (*set_memory_fn)(unsigned long, int);
static set_memory_fn g_set_memory_rw = NULL;
static set_memory_fn g_set_memory_ro = NULL;
typedef void (*mmput_fn)(struct mm_struct *);
static mmput_fn g_mmput = NULL;
typedef void (*iounmap_fn)(volatile void __iomem *);
static iounmap_fn g_iounmap = NULL;
typedef int (*remap_pfn_range_fn)(struct vm_area_struct *, unsigned long,
				  unsigned long, unsigned long, pgprot_t);
static remap_pfn_range_fn g_remap_pfn_range = NULL;
typedef unsigned long (*vm_mmap_fn)(struct file *, unsigned long, unsigned long,
				    unsigned long, unsigned long, unsigned long);
typedef struct vm_area_struct *(*find_vma_fn)(struct mm_struct *, unsigned long);
typedef unsigned int (*handle_mm_fault_fn)(struct vm_area_struct *, unsigned long,
					   unsigned int, struct pt_regs *);
typedef int (*vm_munmap_fn)(unsigned long, size_t);
static vm_mmap_fn g_vm_mmap = NULL;
static find_vma_fn g_find_vma = NULL;
static handle_mm_fault_fn g_handle_mm_fault = NULL;
static vm_munmap_fn g_vm_munmap = NULL;
typedef void (*free_vm_area_fn)(struct vm_struct *);
typedef void (*vunmap_fn)(const void *);
typedef struct vm_struct *(*get_vm_area_caller_fn)(unsigned long, unsigned long,
						   unsigned long, unsigned long,
						   const void *);
typedef int (*ioremap_page_range_fn)(unsigned long, unsigned long,
				     phys_addr_t, pgprot_t);
static free_vm_area_fn g_free_vm_area = NULL;
static vunmap_fn g_vunmap = NULL;
static get_vm_area_caller_fn g_get_vm_area_caller = NULL;
static ioremap_page_range_fn g_ioremap_page_range = NULL;
typedef struct file *(*filp_open_fn)(const char *, int, umode_t);
typedef ssize_t (*kernel_read_fn)(struct file *, void *, size_t, loff_t *);
typedef char *(*file_path_fn)(struct file *, char *, int);
static filp_open_fn g_filp_open = NULL;
static kernel_read_fn g_kernel_read = NULL;
static file_path_fn g_file_path = NULL;
typedef int (*misc_register_fn)(struct miscdevice *);
typedef void (*misc_deregister_fn)(struct miscdevice *);
static misc_register_fn g_misc_register = NULL;
static misc_deregister_fn g_misc_deregister = NULL;
typedef struct perf_event *(*register_user_hw_breakpoint_fn)(struct perf_event_attr *,
							     perf_overflow_handler_t,
							     void *, struct task_struct *);
typedef void (*unregister_hw_breakpoint_fn)(struct perf_event *);
static register_user_hw_breakpoint_fn g_register_user_hw_breakpoint = NULL;
static unregister_hw_breakpoint_fn g_unregister_hw_breakpoint = NULL;
typedef struct perf_event * __percpu *(*register_wide_hw_breakpoint_fn)(struct perf_event_attr *,
								       perf_overflow_handler_t,
								       void *);
typedef void (*unregister_wide_hw_breakpoint_fn)(struct perf_event * __percpu *);
static register_wide_hw_breakpoint_fn g_register_wide_hw_breakpoint = NULL;
static unregister_wide_hw_breakpoint_fn g_unregister_wide_hw_breakpoint = NULL;
typedef void (*fpsimd_preserve_fn)(void);
static fpsimd_preserve_fn g_fpsimd_preserve = NULL;
typedef void (*kthread_use_mm_fn)(struct mm_struct *);
typedef void (*kthread_unuse_mm_fn)(struct mm_struct *);
static kthread_use_mm_fn g_kthread_use_mm = NULL;
static kthread_unuse_mm_fn g_kthread_unuse_mm = NULL;
typedef long (*copy_from_user_nofault_fn)(void *, const void __user *, size_t);
typedef long (*copy_to_user_nofault_fn)(void __user *, const void *, size_t);
static copy_from_user_nofault_fn g_copy_from_user_nofault = NULL;
static copy_to_user_nofault_fn g_copy_to_user_nofault = NULL;
static unsigned long QM_kprobe_resolve(const char *name)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	return QM_kallsyms_lookup_name(name);
#else
	struct kprobe kp;
	unsigned long addr;
	int ret;
	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	ret = register_kprobe(&kp);
	if (ret < 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
#endif
}
struct kprobe *QM_kprobe_register_symbol(const char *name,
					  int (*pre)(struct kprobe *, struct pt_regs *),
					  void (*post)(struct kprobe *, struct pt_regs *, unsigned long))
{
	struct kprobe *kp;
	kp = kzalloc(sizeof(*kp), GFP_KERNEL);
	if (!kp)
		return NULL;
	kp->symbol_name = name;
	kp->pre_handler = pre;
	kp->post_handler = post;
	if (QM_register_kprobe(kp) < 0) {
		kfree(kp);
		return NULL;
	}
	return kp;
}
void QM_kprobe_unregister_symbol(struct kprobe *kp)
{
	if (!kp)
		return;
	QM_unregister_kprobe(kp);
	kfree(kp);
}
typedef unsigned long (*kallsyms_lookup_name_fn)(const char *name);
static kallsyms_lookup_name_fn g_kallsyms_lookup_name = NULL;
unsigned long QM_kallsyms_lookup_name(const char *name)
{
	if (!g_kallsyms_lookup_name || !name)
		return 0;
	return g_kallsyms_lookup_name(name);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
/*
 * 5.4 的 GKI ABI 不导出 register_kprobe/kretprobe、d_path、find_get_pid、
 * find_task_by_vpid、kimage_vaddr、probe_kernel_read、fortify_panic。
 * 这里先用 5.4 ABI 里的 kern_path()/dentry_open()/filp_close() 读取
 * /proc/kallsyms 找到 kallsyms_lookup_name，再用它解析其余符号。
 * 这样 5.4 模块的导入表只保留 GKI KMI 符号。
 */
u64 qm_kimage_vaddr;

void fortify_panic(const char *name)
{
	panic("QM: fortify_panic(%s)\n", name);
}

typedef int (*register_kprobe_fn)(struct kprobe *);
typedef void (*unregister_kprobe_fn)(struct kprobe *);
typedef int (*register_kretprobe_fn)(struct kretprobe *);
typedef void (*unregister_kretprobe_fn)(struct kretprobe *);
typedef char *(*d_path_fn)(const struct path *, char *, int);
typedef struct pid *(*find_get_pid_fn)(pid_t);
typedef struct task_struct *(*find_task_by_vpid_fn)(pid_t);
typedef long (*probe_kernel_read_fn)(void *, const void *, size_t);

static register_kprobe_fn g_register_kprobe;
static unregister_kprobe_fn g_unregister_kprobe;
static register_kretprobe_fn g_register_kretprobe;
static unregister_kretprobe_fn g_unregister_kretprobe;
static d_path_fn g_d_path;
static find_get_pid_fn g_find_get_pid;
static find_task_by_vpid_fn g_find_task_by_vpid;
static probe_kernel_read_fn g_probe_kernel_read;

static int QM_parse_kallsyms_line(char *line, const char *name,
				  unsigned long *out)
{
	char *p = line;
	unsigned long addr = 0;

	while (*p && *p != ' ' && *p != '\t') {
		int c = *p++;

		if (c >= '0' && c <= '9')
			addr = (addr << 4) | (c - '0');
		else if (c >= 'a' && c <= 'f')
			addr = (addr << 4) | (c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			addr = (addr << 4) | (c - 'A' + 10);
		else
			return 0;
	}
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p)
		p++;
	while (*p == ' ' || *p == '\t')
		p++;
	if (!strcmp(p, name)) {
		*out = addr;
		return 1;
	}
	return 0;
}

static int QM_bootstrap_kallsyms(void)
{
	struct path path;
	struct file *f;
	char *buf;
	loff_t pos = 0;
	ssize_t n;
	unsigned long found = 0;
	size_t carry = 0;
	int ret;
	mm_segment_t old_fs;

	if (g_kallsyms_lookup_name)
		return 0;
	ret = kern_path("/proc/kallsyms", LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	f = dentry_open(&path, O_RDONLY, current_cred());
	if (IS_ERR(f))
		return PTR_ERR(f);
	if (!f->f_op || !f->f_op->read) {
		filp_close(f, NULL);
		return -EOPNOTSUPP;
	}
	buf = kmalloc(64 * 1024, GFP_KERNEL);
	if (!buf) {
		filp_close(f, NULL);
		return -ENOMEM;
	}
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	while (1) {
		char *end, *nl, *p;

		n = f->f_op->read(f, buf + carry,
				  64 * 1024 - 1 - carry, &pos);
		if (n <= 0)
			break;
		end = buf + carry + n;
		*end = '\0';
		nl = end;
		while (nl > buf && nl[-1] != '\n')
			nl--;
		if (nl == buf) {
			if (carry + n >= 64 * 1024 - 1)
				break;
			carry += n;
			continue;
		}
		p = buf;
		while (p < nl) {
			char *e = memchr(p, '\n', nl - p);

			if (!e)
				break;
			*e = '\0';
			if (QM_parse_kallsyms_line(p,
					"kallsyms_lookup_name", &found))
				break;
			p = e + 1;
		}
		if (found)
			break;
		carry = end - nl;
		if (carry >= 64 * 1024 - 1)
			break;
		memmove(buf, nl, carry);
	}
	set_fs(old_fs);
	kfree(buf);
	filp_close(f, NULL);
	if (!found)
		return -ENOENT;
	g_kallsyms_lookup_name = (kallsyms_lookup_name_fn)found;
	return 0;
}

static void QM_runtime_init_54(void)
{
	unsigned long a;

	g_register_kprobe = (register_kprobe_fn)
		QM_kallsyms_lookup_name("register_kprobe");
	g_unregister_kprobe = (unregister_kprobe_fn)
		QM_kallsyms_lookup_name("unregister_kprobe");
	g_register_kretprobe = (register_kretprobe_fn)
		QM_kallsyms_lookup_name("register_kretprobe");
	g_unregister_kretprobe = (unregister_kretprobe_fn)
		QM_kallsyms_lookup_name("unregister_kretprobe");
	g_d_path = (d_path_fn)QM_kallsyms_lookup_name("d_path");
	g_find_get_pid = (find_get_pid_fn)
		QM_kallsyms_lookup_name("find_get_pid");
	g_find_task_by_vpid = (find_task_by_vpid_fn)
		QM_kallsyms_lookup_name("find_task_by_vpid");
	g_probe_kernel_read = (probe_kernel_read_fn)
		QM_kallsyms_lookup_name("probe_kernel_read");
	a = QM_kallsyms_lookup_name("kimage_vaddr");
	if (a)
		qm_kimage_vaddr = *(u64 *)a;
	if (!g_register_kprobe || !g_register_kretprobe)
		pr_warn("QM: 5.4 kprobe runtime symbols unresolved\n");
}
#endif

int QM_register_kprobe(struct kprobe *p)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (!g_register_kprobe)
		g_register_kprobe = (register_kprobe_fn)
			QM_kallsyms_lookup_name("register_kprobe");
	if (!g_register_kprobe)
		return -ENOENT;
	return g_register_kprobe(p);
#else
	return register_kprobe(p);
#endif
}

void QM_unregister_kprobe(struct kprobe *p)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (g_unregister_kprobe)
		g_unregister_kprobe(p);
#else
	unregister_kprobe(p);
#endif
}

int QM_register_kretprobe(struct kretprobe *p)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (!g_register_kretprobe)
		g_register_kretprobe = (register_kretprobe_fn)
			QM_kallsyms_lookup_name("register_kretprobe");
	if (!g_register_kretprobe)
		return -ENOENT;
	return g_register_kretprobe(p);
#else
	return register_kretprobe(p);
#endif
}

void QM_unregister_kretprobe(struct kretprobe *p)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (g_unregister_kretprobe)
		g_unregister_kretprobe(p);
#else
	unregister_kretprobe(p);
#endif
}

char *QM_d_path(const struct path *path, char *buf, int buflen)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (!g_d_path)
		return ERR_PTR(-ENOENT);
	return g_d_path(path, buf, buflen);
#else
	return d_path(path, buf, buflen);
#endif
}

struct pid *QM_find_get_pid(pid_t nr)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (!g_find_get_pid)
		return NULL;
	return g_find_get_pid(nr);
#else
	return find_get_pid(nr);
#endif
}

struct task_struct *QM_find_task_by_vpid(pid_t nr)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (!g_find_task_by_vpid)
		return NULL;
	return g_find_task_by_vpid(nr);
#else
	return find_task_by_vpid(nr);
#endif
}

long QM_probe_kernel_read(void *dst, const void *src, size_t size)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
	if (!g_probe_kernel_read)
		return -ENOENT;
	return g_probe_kernel_read(dst, src, size);
#else
	return copy_from_kernel_nofault(dst, src, size);
#endif
}
static inline bool QM_pte_valid_cont(pte_t pte)
{
	return (pte_val(pte) & PTE_VALID) && (pte_val(pte) & PTE_CONT);
}
pte_t QM_ptep_get(pte_t *ptep)
{
	pte_t pte = READ_ONCE(*ptep);
	if (g_contpte_ptep_get && QM_pte_valid_cont(pte))
		return g_contpte_ptep_get(ptep, pte);
	return pte;
}
unsigned long QM_clear_user(void __user *to, unsigned long n)
{
	unsigned long i;
	char __user *p;
	if (g_arch_clear_user)
		return g_arch_clear_user(to, n);
	p = (char __user *)to;
	for (i = 0; i < n; i++) {
		if (put_user(0, p + i))
			return n - i;
	}
	return 0;
}
int QM_set_memory_rw(unsigned long addr, int numpages)
{
	if (!g_set_memory_rw)
		return -EOPNOTSUPP;
	return g_set_memory_rw(addr, numpages);
}
int QM_set_memory_ro(unsigned long addr, int numpages)
{
	if (!g_set_memory_ro)
		return -EOPNOTSUPP;
	return g_set_memory_ro(addr, numpages);
}
int QM_kthread_use_mm(struct mm_struct *mm)
{
	if (!mm)
		return -EINVAL;
	if (!g_kthread_use_mm)
		return -EOPNOTSUPP;
	g_kthread_use_mm(mm);
	return 0;
}
void QM_kthread_unuse_mm(struct mm_struct *mm)
{
	if (!mm || !g_kthread_unuse_mm)
		return;
	g_kthread_unuse_mm(mm);
}
void QM_mmput(struct mm_struct *mm)
{
	if (g_mmput)
		g_mmput(mm);
}
void QM_iounmap(volatile void __iomem *addr)
{
	if (g_iounmap)
		g_iounmap(addr);
}
int QM_remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
			 unsigned long pfn, unsigned long size, pgprot_t prot)
{
	if (!g_remap_pfn_range)
		return -EOPNOTSUPP;
	return g_remap_pfn_range(vma, addr, pfn, size, prot);
}
unsigned long QM_vm_mmap(struct file *file, unsigned long addr,
			   unsigned long len, unsigned long prot,
			   unsigned long flag, unsigned long offset)
{
	if (!g_vm_mmap)
		return -ENOMEM;
	return g_vm_mmap(file, addr, len, prot, flag, offset);
}
struct vm_area_struct *QM_find_vma(struct mm_struct *mm, unsigned long addr)
{
	if (!g_find_vma)
		return NULL;
	return g_find_vma(mm, addr);
}
unsigned int QM_handle_mm_fault(struct vm_area_struct *vma, unsigned long addr,
				unsigned int flags, struct pt_regs *regs)
{
	if (!g_handle_mm_fault)
		return VM_FAULT_SIGBUS;
	return g_handle_mm_fault(vma, addr, flags, regs);
}
int QM_vm_munmap(unsigned long start, size_t len)
{
	if (!g_vm_munmap)
		return -EOPNOTSUPP;
	return g_vm_munmap(start, len);
}
void QM_free_vm_area(struct vm_struct *area)
{
	if (g_free_vm_area)
		g_free_vm_area(area);
}
void QM_vunmap(const void *addr, struct vm_struct *area)
{
	if (g_vunmap) {
		g_vunmap(addr);
		return;
	}
	if (g_free_vm_area && area)
		g_free_vm_area(area);
}
struct vm_struct *QM_get_vm_area_caller(unsigned long size, unsigned long flags,
					  unsigned long start, unsigned long end,
					  const void *caller)
{
	if (!g_get_vm_area_caller)
		return NULL;
	return g_get_vm_area_caller(size, flags, start, end, caller);
}
int QM_ioremap_page_range(unsigned long addr, unsigned long end,
			    phys_addr_t phys_addr, pgprot_t prot)
{
	if (!g_ioremap_page_range)
		return -EOPNOTSUPP;
	return g_ioremap_page_range(addr, end, phys_addr, prot);
}
struct file *QM_filp_open(const char *filename, int flags, umode_t mode)
{
	if (!g_filp_open)
		return ERR_PTR(-EOPNOTSUPP);
	return g_filp_open(filename, flags, mode);
}
ssize_t QM_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos)
{
	if (!g_kernel_read)
		return -EOPNOTSUPP;
	return g_kernel_read(file, buf, count, pos);
}
char *QM_file_path(struct file *filp, char *buf, int buflen)
{
	if (!g_file_path)
		return ERR_PTR(-EOPNOTSUPP);
	return g_file_path(filp, buf, buflen);
}
int QM_misc_register(struct miscdevice *misc)
{
	if (!g_misc_register)
		return -EOPNOTSUPP;
	return g_misc_register(misc);
}
void QM_misc_deregister(struct miscdevice *misc)
{
	if (g_misc_deregister)
		g_misc_deregister(misc);
}
struct perf_event *QM_register_user_hw_breakpoint(struct perf_event_attr *attr,
						    QM_perf_overflow_handler_t triggered,
						    void *context, struct task_struct *tsk)
{
	if (!g_register_user_hw_breakpoint)
		return ERR_PTR(-EOPNOTSUPP);
	return g_register_user_hw_breakpoint(attr, (perf_overflow_handler_t)triggered,
					     context, tsk);
}
void QM_unregister_hw_breakpoint(struct perf_event *bp)
{
	if (g_unregister_hw_breakpoint)
		g_unregister_hw_breakpoint(bp);
}
struct perf_event * __percpu *QM_register_wide_hw_breakpoint(struct perf_event_attr *attr,
							       QM_perf_overflow_handler_t triggered,
							       void *context)
{
	if (!g_register_wide_hw_breakpoint)
		return (struct perf_event * __percpu *)ERR_PTR(-EOPNOTSUPP);
	return g_register_wide_hw_breakpoint(attr, (perf_overflow_handler_t)triggered,
					     context);
}
void QM_unregister_wide_hw_breakpoint(struct perf_event * __percpu *cpu_events)
{
	if (g_unregister_wide_hw_breakpoint && cpu_events)
		g_unregister_wide_hw_breakpoint(cpu_events);
}
bool QM_fpsimd_preserve_current_state(void)
{
	if (!g_fpsimd_preserve)
		return false;
	g_fpsimd_preserve();
	return true;
}
long QM_copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
	if (!g_copy_from_user_nofault)
		return -EFAULT;
	return g_copy_from_user_nofault(dst, src, size);
}
long QM_copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
	if (!g_copy_to_user_nofault)
		return -EFAULT;
	return g_copy_to_user_nofault(dst, src, size);
}
int QM_sym_init(void)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
	if (QM_bootstrap_kallsyms())
		pr_warn("QM: /proc/kallsyms bootstrap failed, 5.4 symbols unavailable\n");
	QM_runtime_init_54();
#endif
	g_contpte_ptep_get = (contpte_ptep_get_fn)QM_kprobe_resolve("contpte_ptep_get");
	g_arch_clear_user = (arch_clear_user_fn)QM_kprobe_resolve("__arch_clear_user");
	g_set_memory_rw = (set_memory_fn)QM_kprobe_resolve("set_memory_rw");
	g_set_memory_ro = (set_memory_fn)QM_kprobe_resolve("set_memory_ro");
	g_mmput = (mmput_fn)QM_kprobe_resolve("mmput");
	g_iounmap = (iounmap_fn)QM_kprobe_resolve("iounmap");
	g_remap_pfn_range = (remap_pfn_range_fn)QM_kprobe_resolve("remap_pfn_range");
	g_vm_mmap = (vm_mmap_fn)QM_kprobe_resolve("vm_mmap");
	g_find_vma = (find_vma_fn)QM_kprobe_resolve("find_vma");
	g_handle_mm_fault = (handle_mm_fault_fn)QM_kprobe_resolve("handle_mm_fault");
	g_vm_munmap = (vm_munmap_fn)QM_kprobe_resolve("vm_munmap");
	g_free_vm_area = (free_vm_area_fn)QM_kprobe_resolve("free_vm_area");
	g_vunmap = (vunmap_fn)QM_kprobe_resolve("vunmap");
	g_get_vm_area_caller = (get_vm_area_caller_fn)QM_kprobe_resolve("__get_vm_area_caller");
	g_ioremap_page_range = (ioremap_page_range_fn)QM_kprobe_resolve("ioremap_page_range");
	g_filp_open = (filp_open_fn)QM_kprobe_resolve("filp_open");
	g_kernel_read = (kernel_read_fn)QM_kprobe_resolve("kernel_read");
	g_file_path = (file_path_fn)QM_kprobe_resolve("file_path");
	g_register_user_hw_breakpoint = (register_user_hw_breakpoint_fn)QM_kprobe_resolve("register_user_hw_breakpoint");
	g_unregister_hw_breakpoint = (unregister_hw_breakpoint_fn)QM_kprobe_resolve("unregister_hw_breakpoint");
	g_register_wide_hw_breakpoint = (register_wide_hw_breakpoint_fn)
		QM_kprobe_resolve("register_wide_hw_breakpoint");
	g_unregister_wide_hw_breakpoint = (unregister_wide_hw_breakpoint_fn)
		QM_kprobe_resolve("unregister_wide_hw_breakpoint");
	g_fpsimd_preserve = (fpsimd_preserve_fn)
		QM_kprobe_resolve("fpsimd_preserve_current_state");
	g_copy_from_user_nofault = (copy_from_user_nofault_fn)QM_kprobe_resolve("copy_from_user_nofault");
	g_copy_to_user_nofault = (copy_to_user_nofault_fn)QM_kprobe_resolve("copy_to_user_nofault");
	g_misc_register = (misc_register_fn)QM_kprobe_resolve("misc_register");
	g_misc_deregister = (misc_deregister_fn)QM_kprobe_resolve("misc_deregister");
	g_kthread_use_mm = (kthread_use_mm_fn)QM_kprobe_resolve("kthread_use_mm");
	g_kthread_unuse_mm = (kthread_unuse_mm_fn)QM_kprobe_resolve("kthread_unuse_mm");
	g_kallsyms_lookup_name = (kallsyms_lookup_name_fn)QM_kprobe_resolve("kallsyms_lookup_name");
	pr_info("QM: sym misc=%px/%px\n",
		(void *)g_misc_register, (void *)g_misc_deregister);
	pr_info("QM: sym use_mm=%px/%px\n",
		(void *)g_kthread_use_mm, (void *)g_kthread_unuse_mm);
	if (!g_kthread_use_mm || !g_kthread_unuse_mm)
		pr_warn("QM: kthread_use_mm 未解析到, 影子页跳板不可用\n");
	if (!g_kallsyms_lookup_name)
		pr_warn("QM: kallsyms_lookup_name 未解析到, ftrace hook do_mem_abort 不可用\n");
	pr_info("QM: sym vmap=%px/%px/%px/%px filp=%px kread=%px fpath=%px hwbp=%px/%px/%px nofault=%px/%px misc=%px/%px\n",
		(void *)g_free_vm_area, (void *)g_vunmap, (void *)g_get_vm_area_caller, (void *)g_ioremap_page_range,
		(void *)g_filp_open, (void *)g_kernel_read, (void *)g_file_path,
		(void *)g_register_user_hw_breakpoint, (void *)g_unregister_hw_breakpoint,
		(void *)g_register_wide_hw_breakpoint,
		(void *)g_copy_from_user_nofault, (void *)g_copy_to_user_nofault,
		(void *)g_misc_register, (void *)g_misc_deregister);
	return 0;
}
void QM_sym_exit(void)
{
	g_contpte_ptep_get = NULL;
	g_arch_clear_user = NULL;
	g_set_memory_rw = NULL;
	g_set_memory_ro = NULL;
	g_mmput = NULL;
	g_iounmap = NULL;
	g_remap_pfn_range = NULL;
	g_vm_mmap = NULL;
	g_find_vma = NULL;
	g_handle_mm_fault = NULL;
	g_vm_munmap = NULL;
	g_free_vm_area = NULL;
	g_vunmap = NULL;
	g_get_vm_area_caller = NULL;
	g_ioremap_page_range = NULL;
	g_filp_open = NULL;
	g_kernel_read = NULL;
	g_file_path = NULL;
	g_register_user_hw_breakpoint = NULL;
	g_unregister_hw_breakpoint = NULL;
	g_register_wide_hw_breakpoint = NULL;
	g_unregister_wide_hw_breakpoint = NULL;
	g_fpsimd_preserve = NULL;
	g_copy_from_user_nofault = NULL;
	g_copy_to_user_nofault = NULL;
	g_misc_register = NULL;
	g_misc_deregister = NULL;
	g_kthread_use_mm = NULL;
	g_kthread_unuse_mm = NULL;
}
