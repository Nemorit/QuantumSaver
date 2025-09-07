/*
 * QDK Role-Based Access Control (RBAC) Engine
 * Advanced role-based access control with fine-grained permissions
 * Implements multi-layer security with dynamic role assignment
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/hashtable.h>
#include <linux/rbtree.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/time.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "../kernel_module/qdk_common.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("QDK RBAC Engine - Role-Based Access Control");

// RBAC Configuration
#define QDK_MAX_ROLES 256
#define QDK_MAX_PERMISSIONS 1024
#define QDK_MAX_RESOURCES 2048
#define QDK_MAX_ACTIONS 64
#define QDK_ROLE_NAME_MAX 64
#define QDK_RESOURCE_NAME_MAX 256
#define QDK_ACTION_NAME_MAX 32

// Permission flags
#define QDK_PERM_READ     0x01
#define QDK_PERM_WRITE    0x02
#define QDK_PERM_EXECUTE  0x04
#define QDK_PERM_DELETE   0x08
#define QDK_PERM_CREATE   0x10
#define QDK_PERM_ADMIN    0x20
#define QDK_PERM_ALL      0x3F

// Role hierarchy levels
enum qdk_role_level {
    QDK_LEVEL_SYSTEM = 0,    // System-level roles
    QDK_LEVEL_ADMIN = 1,     // Administrative roles  
    QDK_LEVEL_USER = 2,      // User-level roles
    QDK_LEVEL_GUEST = 3      // Guest roles
};

// Permission structure
struct qdk_permission {
    char resource[QDK_RESOURCE_NAME_MAX];
    char action[QDK_ACTION_NAME_MAX];
    u32 flags;
    struct timespec64 granted_time;
    struct timespec64 expires_time;
    bool is_temporary;
    struct hlist_node hash_node;
};

// Role structure
struct qdk_role {
    char name[QDK_ROLE_NAME_MAX];
    enum qdk_role_level level;
    u32 role_id;
    u32 permission_mask;
    struct list_head permissions;
    struct list_head user_assignments;
    struct rb_node rb_node;
    atomic_t ref_count;
    bool is_active;
    struct timespec64 created_time;
    struct timespec64 last_used;
};

// User-Role assignment
struct qdk_user_role_assignment {
    uid_t uid;
    u32 role_id;
    struct timespec64 assigned_time;
    struct timespec64 expires_time;
    bool is_temporary;
    bool is_active;
    struct list_head user_list;
    struct list_head role_list;
    struct hlist_node hash_node;
};

// Resource access tracking
struct qdk_resource_access {
    char resource[QDK_RESOURCE_NAME_MAX];
    uid_t last_access_uid;
    u32 access_count;
    struct timespec64 last_access_time;
    struct hlist_node hash_node;
};

// RBAC Engine state
struct qdk_rbac_engine {
    struct rb_root roles_tree;
    DECLARE_HASHTABLE(permissions_hash, 8);
    DECLARE_HASHTABLE(user_roles_hash, 8);
    DECLARE_HASHTABLE(resource_access_hash, 8);
    
    struct mutex engine_mutex;
    spinlock_t access_lock;
    
    atomic_t total_roles;
    atomic_t total_permissions;
    atomic_t total_assignments;
    atomic_t access_checks;
    atomic_t denied_accesses;
    
    bool engine_active;
    struct timespec64 engine_start_time;
};

static struct qdk_rbac_engine rbac_engine;

// Default role definitions
static struct {
    const char *name;
    enum qdk_role_level level;
    u32 permission_mask;
} default_roles[] = {
    {"system_root", QDK_LEVEL_SYSTEM, QDK_PERM_ALL},
    {"admin_full", QDK_LEVEL_ADMIN, QDK_PERM_ALL & ~QDK_PERM_ADMIN},
    {"admin_read", QDK_LEVEL_ADMIN, QDK_PERM_READ | QDK_PERM_EXECUTE},
    {"user_standard", QDK_LEVEL_USER, QDK_PERM_READ | QDK_PERM_WRITE | QDK_PERM_EXECUTE},
    {"user_read", QDK_LEVEL_USER, QDK_PERM_READ},
    {"guest_limited", QDK_LEVEL_GUEST, QDK_PERM_READ},
    {NULL, 0, 0}
};

/*
 * Role Management Functions
 */

static struct qdk_role *qdk_rbac_find_role_by_id(u32 role_id)
{
    struct rb_node *node = rbac_engine.roles_tree.rb_node;
    
    while (node) {
        struct qdk_role *role = rb_entry(node, struct qdk_role, rb_node);
        
        if (role_id < role->role_id)
            node = node->rb_left;
        else if (role_id > role->role_id)
            node = node->rb_right;
        else
            return role;
    }
    return NULL;
}

static int qdk_rbac_insert_role(struct qdk_role *new_role)
{
    struct rb_node **new_node = &rbac_engine.roles_tree.rb_node;
    struct rb_node *parent = NULL;
    
    while (*new_node) {
        struct qdk_role *role = rb_entry(*new_node, struct qdk_role, rb_node);
        
        parent = *new_node;
        if (new_role->role_id < role->role_id)
            new_node = &((*new_node)->rb_left);
        else if (new_role->role_id > role->role_id)
            new_node = &((*new_node)->rb_right);
        else
            return -EEXIST;  // Role already exists
    }
    
    rb_link_node(&new_role->rb_node, parent, new_node);
    rb_insert_color(&new_role->rb_node, &rbac_engine.roles_tree);
    atomic_inc(&rbac_engine.total_roles);
    
    return 0;
}

static struct qdk_role *qdk_rbac_create_role(const char *name, 
                                           enum qdk_role_level level,
                                           u32 permission_mask)
{
    struct qdk_role *role;
    static u32 next_role_id = 1;
    
    role = kzalloc(sizeof(*role), GFP_KERNEL);
    if (!role)
        return NULL;
    
    strncpy(role->name, name, QDK_ROLE_NAME_MAX - 1);
    role->level = level;
    role->role_id = next_role_id++;
    role->permission_mask = permission_mask;
    role->is_active = true;
    
    INIT_LIST_HEAD(&role->permissions);
    INIT_LIST_HEAD(&role->user_assignments);
    atomic_set(&role->ref_count, 1);
    ktime_get_real_ts64(&role->created_time);
    
    if (qdk_rbac_insert_role(role) != 0) {
        kfree(role);
        return NULL;
    }
    
    QDK_LOG_INFO("Created role '%s' (ID:%u, Level:%d)", name, role->role_id, level);
    return role;
}

/*
 * Permission Management
 */

static struct qdk_permission *qdk_rbac_find_permission(const char *resource,
                                                      const char *action)
{
    struct qdk_permission *perm;
    u32 hash = jhash2((u32*)resource, strlen(resource)/4, 0) ^ 
               jhash2((u32*)action, strlen(action)/4, 0);
    
    hash_for_each_possible(rbac_engine.permissions_hash, perm, hash_node, hash) {
        if (strcmp(perm->resource, resource) == 0 && 
            strcmp(perm->action, action) == 0) {
            return perm;
        }
    }
    return NULL;
}

static int qdk_rbac_add_permission(const char *resource, const char *action,
                                  u32 flags, bool is_temporary, 
                                  unsigned long expires_sec)
{
    struct qdk_permission *perm;
    u32 hash;
    
    perm = qdk_rbac_find_permission(resource, action);
    if (perm) {
        // Update existing permission
        perm->flags |= flags;
        if (is_temporary && expires_sec > 0) {
            perm->is_temporary = true;
            ktime_get_real_ts64(&perm->expires_time);
            perm->expires_time.tv_sec += expires_sec;
        }
        return 0;
    }
    
    // Create new permission
    perm = kzalloc(sizeof(*perm), GFP_KERNEL);
    if (!perm)
        return -ENOMEM;
    
    strncpy(perm->resource, resource, QDK_RESOURCE_NAME_MAX - 1);
    strncpy(perm->action, action, QDK_ACTION_NAME_MAX - 1);
    perm->flags = flags;
    perm->is_temporary = is_temporary;
    ktime_get_real_ts64(&perm->granted_time);
    
    if (is_temporary && expires_sec > 0) {
        perm->expires_time = perm->granted_time;
        perm->expires_time.tv_sec += expires_sec;
    }
    
    hash = jhash2((u32*)resource, strlen(resource)/4, 0) ^ 
           jhash2((u32*)action, strlen(action)/4, 0);
    hash_add(rbac_engine.permissions_hash, &perm->hash_node, hash);
    atomic_inc(&rbac_engine.total_permissions);
    
    return 0;
}

/*
 * User-Role Assignment Management
 */

static struct qdk_user_role_assignment *qdk_rbac_find_user_assignment(uid_t uid)
{
    struct qdk_user_role_assignment *assignment;
    
    hash_for_each_possible(rbac_engine.user_roles_hash, assignment, 
                          hash_node, uid) {
        if (assignment->uid == uid && assignment->is_active)
            return assignment;
    }
    return NULL;
}

static int qdk_rbac_assign_role_to_user(uid_t uid, u32 role_id, 
                                       bool is_temporary, 
                                       unsigned long expires_sec)
{
    struct qdk_user_role_assignment *assignment;
    struct qdk_role *role;
    
    role = qdk_rbac_find_role_by_id(role_id);
    if (!role || !role->is_active) {
        QDK_LOG_WARNING("Attempted to assign non-existent role %u to UID %u", 
                       role_id, uid);
        return -ENOENT;
    }
    
    // Check if user already has a role assigned
    assignment = qdk_rbac_find_user_assignment(uid);
    if (assignment) {
        // Update existing assignment
        assignment->role_id = role_id;
        ktime_get_real_ts64(&assignment->assigned_time);
        if (is_temporary && expires_sec > 0) {
            assignment->is_temporary = true;
            assignment->expires_time = assignment->assigned_time;
            assignment->expires_time.tv_sec += expires_sec;
        }
        return 0;
    }
    
    // Create new assignment
    assignment = kzalloc(sizeof(*assignment), GFP_KERNEL);
    if (!assignment)
        return -ENOMEM;
    
    assignment->uid = uid;
    assignment->role_id = role_id;
    assignment->is_temporary = is_temporary;
    assignment->is_active = true;
    ktime_get_real_ts64(&assignment->assigned_time);
    
    if (is_temporary && expires_sec > 0) {
        assignment->expires_time = assignment->assigned_time;
        assignment->expires_time.tv_sec += expires_sec;
    }
    
    hash_add(rbac_engine.user_roles_hash, &assignment->hash_node, uid);
    list_add(&assignment->role_list, &role->user_assignments);
    atomic_inc(&rbac_engine.total_assignments);
    atomic_inc(&role->ref_count);
    
    QDK_LOG_INFO("Assigned role %u to UID %u (temporary: %s)", 
                role_id, uid, is_temporary ? "yes" : "no");
    
    return 0;
}

/*
 * Core RBAC Permission Check
 */

int qdk_rbac_check_permission(enum qdk_user_role role, const char *resource,
                             const char *action)
{
    struct qdk_user_role_assignment *assignment;
    struct qdk_role *rbac_role;
    struct qdk_permission *perm;
    struct qdk_resource_access *access_record;
    struct timespec64 now;
    uid_t current_uid;
    u32 hash;
    unsigned long flags;
    int ret = -EACCES;
    
    if (!rbac_engine.engine_active) {
        QDK_LOG_WARNING("RBAC engine not active");
        return -ENODEV;
    }
    
    current_uid = current_uid();
    ktime_get_real_ts64(&now);
    
    mutex_lock(&rbac_engine.engine_mutex);
    atomic_inc(&rbac_engine.access_checks);
    
    // Find user's role assignment
    assignment = qdk_rbac_find_user_assignment(current_uid);
    if (!assignment) {
        QDK_LOG_WARNING("No role assignment found for UID %u", current_uid);
        goto access_denied;
    }
    
    // Check if assignment has expired
    if (assignment->is_temporary && 
        timespec64_compare(&now, &assignment->expires_time) > 0) {
        QDK_LOG_WARNING("Role assignment expired for UID %u", current_uid);
        assignment->is_active = false;
        goto access_denied;
    }
    
    // Get the actual role
    rbac_role = qdk_rbac_find_role_by_id(assignment->role_id);
    if (!rbac_role || !rbac_role->is_active) {
        QDK_LOG_WARNING("Invalid role %u for UID %u", assignment->role_id, current_uid);
        goto access_denied;
    }
    
    // Update last used time
    rbac_role->last_used = now;
    
    // Find specific permission
    perm = qdk_rbac_find_permission(resource, action);
    if (!perm) {
        // Check role-level permission mask
        u32 required_flag = 0;
        if (strcmp(action, "read") == 0) required_flag = QDK_PERM_READ;
        else if (strcmp(action, "write") == 0) required_flag = QDK_PERM_WRITE;
        else if (strcmp(action, "execute") == 0) required_flag = QDK_PERM_EXECUTE;
        else if (strcmp(action, "delete") == 0) required_flag = QDK_PERM_DELETE;
        else if (strcmp(action, "create") == 0) required_flag = QDK_PERM_CREATE;
        else if (strcmp(action, "admin") == 0) required_flag = QDK_PERM_ADMIN;
        
        if (required_flag && (rbac_role->permission_mask & required_flag)) {
            ret = 0;  // Permission granted by role mask
            goto access_granted;
        } else {
            QDK_LOG_INFO("Permission '%s' on '%s' denied by role mask for UID %u", 
                        action, resource, current_uid);
            goto access_denied;
        }
    }
    
    // Check if specific permission has expired
    if (perm->is_temporary && 
        timespec64_compare(&now, &perm->expires_time) > 0) {
        QDK_LOG_INFO("Permission expired for resource '%s' action '%s'", 
                    resource, action);
        goto access_denied;
    }
    
    ret = 0;  // Permission granted
    
access_granted:
    // Record successful access
    hash = jhash(resource, strlen(resource), 0);
    spin_lock_irqsave(&rbac_engine.access_lock, flags);
    hash_for_each_possible(rbac_engine.resource_access_hash, access_record, 
                          hash_node, hash) {
        if (strcmp(access_record->resource, resource) == 0) {
            access_record->last_access_uid = current_uid;
            access_record->access_count++;
            access_record->last_access_time = now;
            spin_unlock_irqrestore(&rbac_engine.access_lock, flags);
            goto unlock_and_return;
        }
    }
    
    // Create new access record
    access_record = kzalloc(sizeof(*access_record), GFP_ATOMIC);
    if (access_record) {
        strncpy(access_record->resource, resource, QDK_RESOURCE_NAME_MAX - 1);
        access_record->last_access_uid = current_uid;
        access_record->access_count = 1;
        access_record->last_access_time = now;
        hash_add(rbac_engine.resource_access_hash, &access_record->hash_node, hash);
    }
    spin_unlock_irqrestore(&rbac_engine.access_lock, flags);
    
    goto unlock_and_return;
    
access_denied:
    atomic_inc(&rbac_engine.denied_accesses);
    QDK_LOG_WARNING("Access denied: UID %u, Resource '%s', Action '%s'",
                   current_uid, resource, action);
    
unlock_and_return:
    mutex_unlock(&rbac_engine.engine_mutex);
    return ret;
}

/*
 * Auto-role assignment based on traditional QDK roles
 */

static u32 qdk_map_traditional_role_to_rbac(enum qdk_user_role traditional_role)
{
    switch (traditional_role) {
        case QDK_ROLE_ROOT:
            return 1;  // system_root
        case QDK_ROLE_ADMIN:
            return 2;  // admin_full
        case QDK_ROLE_USER:
            return 4;  // user_standard
        case QDK_ROLE_GUEST:
            return 6;  // guest_limited
        case QDK_ROLE_DENIED:
        default:
            return 0;  // No role
    }
}

int qdk_rbac_auto_assign_role(uid_t uid, enum qdk_user_role traditional_role)
{
    u32 rbac_role_id = qdk_map_traditional_role_to_rbac(traditional_role);
    
    if (rbac_role_id == 0) {
        QDK_LOG_WARNING("Cannot map traditional role %d to RBAC role", traditional_role);
        return -EINVAL;
    }
    
    return qdk_rbac_assign_role_to_user(uid, rbac_role_id, false, 0);
}

/*
 * Proc filesystem interface
 */

static int qdk_rbac_proc_show(struct seq_file *m, void *v)
{
    seq_printf(m, "QDK RBAC Engine Status:\n");
    seq_printf(m, "Engine Active: %s\n", rbac_engine.engine_active ? "YES" : "NO");
    seq_printf(m, "Total Roles: %d\n", atomic_read(&rbac_engine.total_roles));
    seq_printf(m, "Total Permissions: %d\n", atomic_read(&rbac_engine.total_permissions));
    seq_printf(m, "Total Assignments: %d\n", atomic_read(&rbac_engine.total_assignments));
    seq_printf(m, "Access Checks: %d\n", atomic_read(&rbac_engine.access_checks));
    seq_printf(m, "Denied Accesses: %d\n", atomic_read(&rbac_engine.denied_accesses));
    
    return 0;
}

static int qdk_rbac_proc_open(struct inode *inode, struct file *file)
{
    return single_open(file, qdk_rbac_proc_show, NULL);
}

static const struct proc_ops qdk_rbac_proc_ops = {
    .proc_open = qdk_rbac_proc_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/*
 * Initialize RBAC Engine
 */

int qdk_rbac_engine_init(void)
{
    int i, ret = 0;
    
    QDK_LOG_INFO("Initializing RBAC Engine");
    
    // Initialize engine state
    memset(&rbac_engine, 0, sizeof(rbac_engine));
    rbac_engine.roles_tree = RB_ROOT;
    mutex_init(&rbac_engine.engine_mutex);
    spin_lock_init(&rbac_engine.access_lock);
    
    hash_init(rbac_engine.permissions_hash);
    hash_init(rbac_engine.user_roles_hash);
    hash_init(rbac_engine.resource_access_hash);
    
    atomic_set(&rbac_engine.total_roles, 0);
    atomic_set(&rbac_engine.total_permissions, 0);
    atomic_set(&rbac_engine.total_assignments, 0);
    atomic_set(&rbac_engine.access_checks, 0);
    atomic_set(&rbac_engine.denied_accesses, 0);
    
    ktime_get_real_ts64(&rbac_engine.engine_start_time);
    
    // Create default roles
    for (i = 0; default_roles[i].name != NULL; i++) {
        struct qdk_role *role = qdk_rbac_create_role(default_roles[i].name,
                                                   default_roles[i].level,
                                                   default_roles[i].permission_mask);
        if (!role) {
            QDK_LOG_ERROR("Failed to create default role: %s", default_roles[i].name);
            ret = -ENOMEM;
            goto cleanup;
        }
    }
    
    // Create proc entry
    proc_create("qdk_rbac", 0400, NULL, &qdk_rbac_proc_ops);
    
    rbac_engine.engine_active = true;
    
    QDK_LOG_INFO("RBAC Engine initialized with %d default roles", 
                atomic_read(&rbac_engine.total_roles));
    
    return 0;
    
cleanup:
    // Cleanup would go here in case of failure
    return ret;
}

/*
 * Cleanup RBAC Engine  
 */

void qdk_rbac_engine_exit(void)
{
    QDK_LOG_INFO("RBAC Engine shutdown");
    
    rbac_engine.engine_active = false;
    
    remove_proc_entry("qdk_rbac", NULL);
    
    // TODO: Cleanup all allocated structures
    // This would involve walking through all hash tables and rb-trees
    // to free allocated memory
    
    QDK_LOG_INFO("RBAC Engine final stats - Checks: %d, Denied: %d",
                atomic_read(&rbac_engine.access_checks),
                atomic_read(&rbac_engine.denied_accesses));
}

EXPORT_SYMBOL(qdk_rbac_check_permission);
EXPORT_SYMBOL(qdk_rbac_auto_assign_role);
EXPORT_SYMBOL(qdk_rbac_engine_init);
EXPORT_SYMBOL(qdk_rbac_engine_exit);