#ifndef _QM_SYM_H_
#define _QM_SYM_H_
#include <linux/types.h>
#include <linux/compiler.h>
#include <asm/page.h>
#include <asm/pgtable.h>
struct mm_struct;
struct vm_area_struct;
struct vm_struct;
struct file;
struct perf_event;
struct perf_event_attr;
struct perf_sample_data;
struct pt_regs;
struct task_struct;
struct kprobe;
struct kretprobe;
struct path;
struct pid;
typedef void (*QM_perf_overflow_handler_t)(struct perf_event *,
					     struct perf_sample_data *,
					     struct pt_regs *);
pte_t QM_ptep_get(pte_t *ptep);
unsigned long QM_clear_user(void __user *to, unsigned long n);
int QM_kthread_use_mm(struct mm_struct *mm);
void QM_kthread_unuse_mm(struct mm_struct *mm);
int QM_set_memory_rw(unsigned long addr, int numpages);
int QM_set_memory_ro(unsigned long addr, int numpages);
void QM_mmput(struct mm_struct *mm);
void QM_iounmap(volatile void __iomem *addr);
int QM_remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
			 unsigned long pfn, unsigned long size, pgprot_t prot);
unsigned long QM_vm_mmap(struct file *file, unsigned long addr,
			   unsigned long len, unsigned long prot,
			   unsigned long flag, unsigned long offset);
struct vm_area_struct *QM_find_vma(struct mm_struct *mm, unsigned long addr);
unsigned int QM_handle_mm_fault(struct vm_area_struct *vma, unsigned long addr,
				unsigned int flags, struct pt_regs *regs);
int QM_vm_munmap(unsigned long start, size_t len);
void QM_free_vm_area(struct vm_struct *area);
void QM_vunmap(const void *addr, struct vm_struct *area);
struct vm_struct *QM_get_vm_area_caller(unsigned long size, unsigned long flags,
					  unsigned long start, unsigned long end,
					  const void *caller);
int QM_ioremap_page_range(unsigned long addr, unsigned long end,
			    phys_addr_t phys_addr, pgprot_t prot);
struct file *QM_filp_open(const char *filename, int flags, umode_t mode);
ssize_t QM_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos);
char *QM_file_path(struct file *filp, char *buf, int buflen);
struct miscdevice;
int QM_misc_register(struct miscdevice *misc);
void QM_misc_deregister(struct miscdevice *misc);
struct sock;
struct sk_buff;
struct net;
struct netlink_kernel_cfg;
struct perf_event *QM_register_user_hw_breakpoint(struct perf_event_attr *attr,
						    QM_perf_overflow_handler_t triggered,
						    void *context, struct task_struct *tsk);
void QM_unregister_hw_breakpoint(struct perf_event *bp);
struct perf_event * __percpu *QM_register_wide_hw_breakpoint(struct perf_event_attr *attr,
							      QM_perf_overflow_handler_t triggered,
							      void *context);
void QM_unregister_wide_hw_breakpoint(struct perf_event * __percpu *cpu_events);
bool QM_fpsimd_preserve_current_state(void);
long QM_copy_from_user_nofault(void *dst, const void __user *src, size_t size);
long QM_copy_to_user_nofault(void __user *dst, const void *src, size_t size);
struct kprobe *QM_kprobe_register_symbol(const char *name,
					  int (*pre)(struct kprobe *, struct pt_regs *),
					  void (*post)(struct kprobe *, struct pt_regs *, unsigned long));
void QM_kprobe_unregister_symbol(struct kprobe *kp);
int QM_register_kprobe(struct kprobe *p);
void QM_unregister_kprobe(struct kprobe *p);
int QM_register_kretprobe(struct kretprobe *p);
void QM_unregister_kretprobe(struct kretprobe *p);
char *QM_d_path(const struct path *path, char *buf, int buflen);
struct pid *QM_find_get_pid(pid_t nr);
struct task_struct *QM_find_task_by_vpid(pid_t nr);
long QM_probe_kernel_read(void *dst, const void *src, size_t size);
unsigned long QM_kallsyms_lookup_name(const char *name);
int QM_sym_init(void);
void QM_sym_exit(void);
#endif
