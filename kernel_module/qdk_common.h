/*
 * QDK Common Header
 * Shared definitions and structures for Quantum Defense Kernel
 */

#ifndef _QDK_COMMON_H
#define _QDK_COMMON_H

#include <linux/types.h>
#include <linux/time.h>

// Version Information
#define QDK_VERSION_MAJOR 1
#define QDK_VERSION_MINOR 0
#define QDK_VERSION_PATCH 0
#define QDK_VERSION_STR "1.0.0"

// Security Configuration
#define QDK_MAX_DENIED_ATTEMPTS 3
#define QDK_LOCKOUT_TIME_SEC 300
#define QDK_MAX_SESSIONS 10
#define QDK_QUANTUM_KEY_SIZE 32
#define QDK_MAX_PATH_LEN 4096
#define QDK_MAX_CONTEXTS 256

// Security Levels
enum qdk_security_level {
    QDK_LEVEL_LOCKDOWN = 0,    // Complete lockdown
    QDK_LEVEL_RESTRICTED = 1,  // Highly restricted
    QDK_LEVEL_NORMAL = 2,      // Normal operation
    QDK_LEVEL_MAINTENANCE = 3  // Maintenance mode
};

// User Roles
enum qdk_user_role {
    QDK_ROLE_DENIED = 0,
    QDK_ROLE_GUEST = 1,
    QDK_ROLE_USER = 2,
    QDK_ROLE_ADMIN = 3,
    QDK_ROLE_ROOT = 4
};

// Hardware Validation Types
enum qdk_hw_validation_type {
    QDK_HW_NONE = 0,
    QDK_HW_TPM = 1,
    QDK_HW_KEYBOARD = 2,
    QDK_HW_USB_TOKEN = 3,
    QDK_HW_FINGERPRINT = 4
};

// Security Context Structure
struct qdk_security_context {
    uid_t uid;
    gid_t gid;
    pid_t pid;
    enum qdk_user_role role;
    unsigned int denied_attempts;
    unsigned long lockout_time;
    bool hardware_validated;
    enum qdk_hw_validation_type hw_type;
    char quantum_token[QDK_QUANTUM_KEY_SIZE];
    struct timespec64 last_access;
    struct timespec64 creation_time;
    char process_name[TASK_COMM_LEN];
    bool is_active;
};

// Statistics Structure
struct qdk_stats {
    unsigned long total_accesses;
    unsigned long denied_accesses;
    unsigned long allowed_accesses;
    unsigned long hw_validation_failures;
    unsigned long quantum_validation_failures;
    unsigned long role_escalation_attempts;
    unsigned long lockdown_activations;
    struct timespec64 last_attack;
    struct timespec64 system_start_time;
};

// Event Types for Logging
enum qdk_event_type {
    QDK_EVENT_ACCESS_GRANTED = 0,
    QDK_EVENT_ACCESS_DENIED = 1,
    QDK_EVENT_HW_VALIDATION_FAIL = 2,
    QDK_EVENT_QUANTUM_VALIDATION_FAIL = 3,
    QDK_EVENT_ROLE_ESCALATION = 4,
    QDK_EVENT_LOCKDOWN_TRIGGERED = 5,
    QDK_EVENT_MAINTENANCE_MODE = 6,
    QDK_EVENT_SYSTEM_COMPROMISE = 7
};

// Security Event Structure
struct qdk_security_event {
    enum qdk_event_type type;
    uid_t uid;
    pid_t pid;
    enum qdk_user_role role;
    struct timespec64 timestamp;
    char description[256];
    char process_name[TASK_COMM_LEN];
    unsigned long additional_data;
};

// Function Prototypes for shared functions
extern int qdk_validate_access(struct task_struct *task);
extern enum qdk_user_role qdk_get_user_role(uid_t uid);
extern bool qdk_check_hardware_validation(struct task_struct *task);
extern void qdk_log_security_event(enum qdk_event_type type, uid_t uid, 
                                  const char *description);
extern int qdk_syscall_filter(struct pt_regs *regs, enum qdk_user_role role);
extern int qdk_rbac_check_permission(enum qdk_user_role role, const char *resource,
                                    const char *action);

// Quantum crypto functions
extern int qdk_quantum_encrypt(const void *plaintext, size_t len, 
                              void *ciphertext, const char *key);
extern int qdk_quantum_decrypt(const void *ciphertext, size_t len,
                              void *plaintext, const char *key);
extern int qdk_quantum_generate_key(char *key, size_t key_len);
extern int qdk_quantum_validate_token(const char *token, size_t token_len);

// Hardware validation functions
extern int qdk_hw_validate_tpm(void);
extern int qdk_hw_validate_keyboard(void);
extern int qdk_hw_validate_usb_token(void);
extern bool qdk_hw_is_physical_console(void);

// Database security functions
extern int qdk_db_validate_query(const char *query, enum qdk_user_role role);
extern int qdk_db_check_table_access(const char *table, enum qdk_user_role role,
                                    const char *operation);
extern void qdk_db_log_access(const char *query, enum qdk_user_role role,
                             bool allowed);

// Utility macros
#define QDK_LOG(level, fmt, ...) \
    printk(level "QDK: " fmt "\n", ##__VA_ARGS__)

#define QDK_LOG_INFO(fmt, ...) \
    QDK_LOG(KERN_INFO, fmt, ##__VA_ARGS__)

#define QDK_LOG_WARNING(fmt, ...) \
    QDK_LOG(KERN_WARNING, fmt, ##__VA_ARGS__)

#define QDK_LOG_ERROR(fmt, ...) \
    QDK_LOG(KERN_ERR, fmt, ##__VA_ARGS__)

#define QDK_ROLE_NAME(role) \
    ((role) == QDK_ROLE_ROOT ? "ROOT" : \
     (role) == QDK_ROLE_ADMIN ? "ADMIN" : \
     (role) == QDK_ROLE_USER ? "USER" : \
     (role) == QDK_ROLE_GUEST ? "GUEST" : "DENIED")

// Security check macros
#define QDK_REQUIRE_ROLE(current_role, required_role) \
    do { \
        if ((current_role) < (required_role)) { \
            QDK_LOG_WARNING("Access denied: role %s < required %s", \
                          QDK_ROLE_NAME(current_role), \
                          QDK_ROLE_NAME(required_role)); \
            return -EACCES; \
        } \
    } while(0)

#define QDK_VALIDATE_POINTER(ptr) \
    do { \
        if (!(ptr)) { \
            QDK_LOG_ERROR("Invalid pointer in %s:%d", __func__, __LINE__); \
            return -EINVAL; \
        } \
    } while(0)

// Rate limiting for security events
#define QDK_RATELIMIT_INTERVAL (60 * HZ)  // 1 minute
#define QDK_RATELIMIT_BURST 10

#endif /* _QDK_COMMON_H */