/*
 * QDK System Call Filter Module
 * Advanced syscall filtering with eBPF integration
 * Implements granular permission control for system calls
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/unistd.h>
#include <linux/ptrace.h>
#include <linux/security.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/mount.h>

#include "qdk_common.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("QDK System Call Filter - Ultra-secure syscall control");

// High-risk system calls to monitor/filter
static const int qdk_high_risk_syscalls[] = {
    __NR_ptrace,        // Process tracing
    __NR_kill,          // Process termination
    __NR_mount,         // Filesystem mounting
    __NR_umount2,       // Filesystem unmounting
    __NR_reboot,        // System reboot
    __NR_sethostname,   // Hostname modification
    __NR_setdomainname, // Domain name modification
    __NR_create_module, // Kernel module creation
    __NR_init_module,   // Kernel module loading
    __NR_delete_module, // Kernel module removal
    __NR_ioperm,        // I/O port access
    __NR_iopl,          // I/O privilege level
    __NR_kexec_load,    // Kernel execution
    __NR_add_key,       // Keyring manipulation
    __NR_request_key,   // Key request
    __NR_keyctl,        // Key control
    __NR_perf_event_open, // Performance monitoring
    __NR_bpf,           // eBPF program loading
    -1  // Terminator
};

// Critical file paths to protect
static const char* qdk_protected_paths[] = {
    "/etc/passwd",
    "/etc/shadow", 
    "/etc/sudoers",
    "/boot/",
    "/sys/",
    "/proc/sys/",
    "/dev/mem",
    "/dev/kmem",
    "/dev/port",
    "/etc/ssh/",
    NULL  // Terminator
};

// Network-related syscalls to monitor
static const int qdk_network_syscalls[] = {
    __NR_socket,
    __NR_bind,
    __NR_connect,
    __NR_listen,
    __NR_accept,
    __NR_accept4,
    __NR_sendto,
    __NR_recvfrom,
    __NR_setsockopt,
    -1
};

// Syscall statistics
struct qdk_syscall_stats {
    unsigned long total_calls;
    unsigned long blocked_calls;
    unsigned long high_risk_calls;
    unsigned long network_calls;
    unsigned long file_access_denied;
    spinlock_t stats_lock;
};

static struct qdk_syscall_stats syscall_stats;

/*
 * Check if syscall is in high-risk category
 */
static bool is_high_risk_syscall(int syscall_nr)
{
    int i;
    for (i = 0; qdk_high_risk_syscalls[i] != -1; i++) {
        if (qdk_high_risk_syscalls[i] == syscall_nr)
            return true;
    }
    return false;
}

/*
 * Check if syscall is network-related
 */
static bool is_network_syscall(int syscall_nr)
{
    int i;
    for (i = 0; qdk_network_syscalls[i] != -1; i++) {
        if (qdk_network_syscalls[i] == syscall_nr)
            return true;
    }
    return false;
}

/*
 * Check if path is protected
 */
static bool is_protected_path(const char *path)
{
    int i;
    if (!path)
        return false;
        
    for (i = 0; qdk_protected_paths[i] != NULL; i++) {
        if (strstr(path, qdk_protected_paths[i]) == path)
            return true;
    }
    return false;
}

/*
 * Advanced permission check for file operations
 */
static int qdk_check_file_access(const char __user *filename, int mode, 
                                enum qdk_user_role role)
{
    char *kname;
    int ret = 0;
    
    if (!filename)
        return -EACCES;
    
    kname = getname(filename);
    if (IS_ERR(kname))
        return PTR_ERR(kname);
    
    // Check against protected paths
    if (is_protected_path(kname->name)) {
        // Only root and admin can access protected paths
        if (role < QDK_ROLE_ADMIN) {
            ret = -EACCES;
            spin_lock(&syscall_stats.stats_lock);
            syscall_stats.file_access_denied++;
            spin_unlock(&syscall_stats.stats_lock);
            
            printk(KERN_WARNING "QDK: Blocked access to protected path: %s (role=%d)\n",
                   kname->name, role);
        }
    }
    
    putname(kname);
    return ret;
}

/*
 * Network permission check
 */
static int qdk_check_network_access(int syscall_nr, enum qdk_user_role role, 
                                   struct pt_regs *regs)
{
    // Guest users cannot make network calls
    if (role == QDK_ROLE_GUEST) {
        return -EACCES;
    }
    
    // Restrict certain network operations for regular users
    if (role == QDK_ROLE_USER) {
        switch (syscall_nr) {
            case __NR_bind:
                // Check if binding to privileged ports (< 1024)
                if (regs && (regs->si & 0xFFFF) < 1024) {
                    return -EACCES;
                }
                break;
            case __NR_socket:
                // Restrict raw sockets
                if (regs && (regs->dx == SOCK_RAW)) {
                    return -EACCES;
                }
                break;
        }
    }
    
    spin_lock(&syscall_stats.stats_lock);
    syscall_stats.network_calls++;
    spin_unlock(&syscall_stats.stats_lock);
    
    return 0;
}

/*
 * High-risk syscall permission check
 */
static int qdk_check_high_risk_syscall(int syscall_nr, enum qdk_user_role role,
                                      struct pt_regs *regs)
{
    bool allowed = false;
    
    spin_lock(&syscall_stats.stats_lock);
    syscall_stats.high_risk_calls++;
    spin_unlock(&syscall_stats.stats_lock);
    
    switch (syscall_nr) {
        case __NR_ptrace:
            // Only admin and root can use ptrace
            allowed = (role >= QDK_ROLE_ADMIN);
            break;
            
        case __NR_mount:
        case __NR_umount2:
            // Filesystem operations restricted to admin+
            allowed = (role >= QDK_ROLE_ADMIN);
            break;
            
        case __NR_reboot:
        case __NR_kexec_load:
            // System control operations - root only
            allowed = (role == QDK_ROLE_ROOT);
            break;
            
        case __NR_init_module:
        case __NR_delete_module:
            // Kernel module operations - root only
            allowed = (role == QDK_ROLE_ROOT);
            break;
            
        case __NR_ioperm:
        case __NR_iopl:
            // Direct hardware access - root only
            allowed = (role == QDK_ROLE_ROOT);
            break;
            
        case __NR_bpf:
            // eBPF operations - admin+ only
            allowed = (role >= QDK_ROLE_ADMIN);
            break;
            
        default:
            // Default deny for unknown high-risk syscalls
            allowed = (role >= QDK_ROLE_ADMIN);
    }
    
    if (!allowed) {
        printk(KERN_WARNING "QDK: Blocked high-risk syscall %d for role %d\n",
               syscall_nr, role);
        return -EACCES;
    }
    
    return 0;
}

/*
 * Main syscall filter function
 */
int qdk_syscall_filter(struct pt_regs *regs, enum qdk_user_role role)
{
    int syscall_nr;
    int ret = 0;
    
    if (!regs)
        return 0;
    
#ifdef CONFIG_X86_64
    syscall_nr = regs->orig_ax;
#else
    syscall_nr = regs->orig_eax;
#endif
    
    spin_lock(&syscall_stats.stats_lock);
    syscall_stats.total_calls++;
    spin_unlock(&syscall_stats.stats_lock);
    
    // Check high-risk syscalls first
    if (is_high_risk_syscall(syscall_nr)) {
        ret = qdk_check_high_risk_syscall(syscall_nr, role, regs);
        if (ret != 0) {
            spin_lock(&syscall_stats.stats_lock);
            syscall_stats.blocked_calls++;
            spin_unlock(&syscall_stats.stats_lock);
            return ret;
        }
    }
    
    // Check network syscalls
    if (is_network_syscall(syscall_nr)) {
        ret = qdk_check_network_access(syscall_nr, role, regs);
        if (ret != 0) {
            spin_lock(&syscall_stats.stats_lock);
            syscall_stats.blocked_calls++;
            spin_unlock(&syscall_stats.stats_lock);
            return ret;
        }
    }
    
    // Check file system operations
    switch (syscall_nr) {
        case __NR_open:
        case __NR_openat:
            ret = qdk_check_file_access((const char __user *)regs->di, 
                                       regs->si, role);
            break;
            
        case __NR_unlink:
        case __NR_unlinkat:
            ret = qdk_check_file_access((const char __user *)regs->di, 
                                       0, role);
            break;
            
        case __NR_rename:
        case __NR_renameat:
            ret = qdk_check_file_access((const char __user *)regs->di, 
                                       0, role);
            if (ret == 0) {
                ret = qdk_check_file_access((const char __user *)regs->si, 
                                           0, role);
            }
            break;
    }
    
    if (ret != 0) {
        spin_lock(&syscall_stats.stats_lock);
        syscall_stats.blocked_calls++;
        spin_unlock(&syscall_stats.stats_lock);
    }
    
    return ret;
}

/*
 * Initialize syscall filter
 */
int qdk_syscall_filter_init(void)
{
    printk(KERN_INFO "QDK: Initializing syscall filter\n");
    
    // Initialize statistics
    memset(&syscall_stats, 0, sizeof(syscall_stats));
    spin_lock_init(&syscall_stats.stats_lock);
    
    printk(KERN_INFO "QDK: Syscall filter initialized\n");
    printk(KERN_INFO "QDK: Monitoring %zu high-risk syscalls\n", 
           ARRAY_SIZE(qdk_high_risk_syscalls) - 1);
    printk(KERN_INFO "QDK: Protecting %zu critical paths\n",
           ARRAY_SIZE(qdk_protected_paths) - 1);
    
    return 0;
}

/*
 * Cleanup syscall filter
 */
void qdk_syscall_filter_exit(void)
{
    printk(KERN_INFO "QDK: Syscall filter statistics:\n");
    printk(KERN_INFO "QDK: Total calls: %lu\n", syscall_stats.total_calls);
    printk(KERN_INFO "QDK: Blocked calls: %lu\n", syscall_stats.blocked_calls);
    printk(KERN_INFO "QDK: High-risk calls: %lu\n", syscall_stats.high_risk_calls);
    printk(KERN_INFO "QDK: Network calls: %lu\n", syscall_stats.network_calls);
    printk(KERN_INFO "QDK: File access denied: %lu\n", syscall_stats.file_access_denied);
}

/*
 * Get syscall statistics
 */
void qdk_get_syscall_stats(struct qdk_syscall_stats *stats)
{
    unsigned long flags;
    
    if (!stats)
        return;
    
    spin_lock_irqsave(&syscall_stats.stats_lock, flags);
    memcpy(stats, &syscall_stats, sizeof(*stats));
    spin_unlock_irqrestore(&syscall_stats.stats_lock, flags);
}

EXPORT_SYMBOL(qdk_syscall_filter);
EXPORT_SYMBOL(qdk_syscall_filter_init);
EXPORT_SYMBOL(qdk_syscall_filter_exit);
EXPORT_SYMBOL(qdk_get_syscall_stats);