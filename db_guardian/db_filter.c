/*
 * QDK Database Guardian - Database Access Filter
 * Advanced database security with query filtering and access control
 * Protects against SQL injection, unauthorized queries, and data exfiltration
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/time.h>
#include <linux/slab.h>
#include <linux/ratelimit.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "../kernel_module/qdk_common.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("QDK Database Guardian - Database Security Filter");

// Database configuration
#define QDK_MAX_QUERY_LENGTH 4096
#define QDK_MAX_TABLE_NAME 128
#define QDK_MAX_COLUMN_NAME 64
#define QDK_MAX_BANNED_KEYWORDS 256
#define QDK_MAX_ALLOWED_TABLES 512

// Query types
enum qdk_query_type {
    QDK_QUERY_SELECT = 0,
    QDK_QUERY_INSERT = 1,
    QDK_QUERY_UPDATE = 2,
    QDK_QUERY_DELETE = 3,
    QDK_QUERY_CREATE = 4,
    QDK_QUERY_DROP = 5,
    QDK_QUERY_ALTER = 6,
    QDK_QUERY_ADMIN = 7,
    QDK_QUERY_UNKNOWN = 8
};

// Threat levels
enum qdk_threat_level {
    QDK_THREAT_NONE = 0,
    QDK_THREAT_LOW = 1,
    QDK_THREAT_MEDIUM = 2,
    QDK_THREAT_HIGH = 3,
    QDK_THREAT_CRITICAL = 4
};

// Database table access permissions
struct qdk_table_permission {
    char table_name[QDK_MAX_TABLE_NAME];
    enum qdk_user_role min_role_select;
    enum qdk_user_role min_role_insert;
    enum qdk_user_role min_role_update;
    enum qdk_user_role min_role_delete;
    bool is_protected;
    bool audit_all_access;
    struct hlist_node hash_node;
};

// Query pattern for threat detection
struct qdk_threat_pattern {
    char pattern[128];
    enum qdk_threat_level threat_level;
    const char *description;
    bool case_sensitive;
};

// Database access statistics
struct qdk_db_stats {
    atomic64_t total_queries;
    atomic64_t blocked_queries;
    atomic64_t select_queries;
    atomic64_t insert_queries;
    atomic64_t update_queries;
    atomic64_t delete_queries;
    atomic64_t admin_queries;
    atomic64_t sql_injection_attempts;
    atomic64_t unauthorized_table_access;
    spinlock_t stats_lock;
};

// Database Guardian state
struct qdk_db_guardian {
    DECLARE_HASHTABLE(table_permissions, 8);
    struct mutex guardian_mutex;
    struct qdk_db_stats stats;
    bool guardian_active;
    bool strict_mode;
    bool audit_mode;
    struct timespec64 guardian_start_time;
};

static struct qdk_db_guardian db_guardian;

// SQL injection threat patterns
static struct qdk_threat_pattern sql_injection_patterns[] = {
    {"' OR '1'='1", QDK_THREAT_CRITICAL, "Classic SQL injection", false},
    {"' OR 1=1", QDK_THREAT_CRITICAL, "Numeric SQL injection", false},
    {"'; DROP TABLE", QDK_THREAT_CRITICAL, "Drop table injection", false},
    {"' UNION SELECT", QDK_THREAT_HIGH, "Union-based injection", false},
    {"' AND SLEEP(", QDK_THREAT_HIGH, "Time-based injection", false},
    {"' OR SLEEP(", QDK_THREAT_HIGH, "Time-based injection", false},
    {"EXEC(", QDK_THREAT_HIGH, "Code execution attempt", false},
    {"xp_cmdshell", QDK_THREAT_CRITICAL, "Command execution", false},
    {"sp_executesql", QDK_THREAT_HIGH, "Dynamic SQL execution", false},
    {"CAST(", QDK_THREAT_MEDIUM, "Type casting", false},
    {"CHAR(", QDK_THREAT_MEDIUM, "Character manipulation", false},
    {"CONCAT(", QDK_THREAT_LOW, "String concatenation", false},
    {"SUBSTRING(", QDK_THREAT_LOW, "String manipulation", false},
    {"/*!*/", QDK_THREAT_MEDIUM, "MySQL comment bypass", false},
    {"--", QDK_THREAT_LOW, "SQL comment", false},
    {"/*", QDK_THREAT_LOW, "SQL comment block", false},
    {NULL, QDK_THREAT_NONE, NULL, false}
};

// Dangerous SQL keywords that require higher privileges
static const char* dangerous_keywords[] = {
    "DROP", "TRUNCATE", "DELETE", "ALTER", "CREATE", 
    "GRANT", "REVOKE", "EXEC", "EXECUTE", "CALL",
    "LOAD_FILE", "INTO OUTFILE", "INTO DUMPFILE",
    "BENCHMARK", "SLEEP", "GET_LOCK", "RELEASE_LOCK",
    NULL
};

// Protected system tables that require admin access
static const char* protected_tables[] = {
    "mysql.user", "mysql.db", "mysql.host", "mysql.tables_priv",
    "mysql.columns_priv", "mysql.procs_priv", "mysql.proxies_priv",
    "information_schema.user_privileges", "information_schema.schema_privileges",
    "information_schema.table_privileges", "information_schema.column_privileges",
    "pg_user", "pg_shadow", "pg_group", "pg_database", "pg_tables",
    "sys.users", "sys.databases", "sys.tables", "sys.columns",
    "sqlite_master", "sqlite_sequence",
    NULL
};

/*
 * Utility Functions
 */

static void qdk_str_to_upper(char *str)
{
    while (*str) {
        *str = toupper(*str);
        str++;
    }
}

static bool qdk_contains_pattern(const char *query, const char *pattern, 
                                bool case_sensitive)
{
    char *query_copy, *pattern_copy;
    char *found;
    bool result = false;
    
    query_copy = kstrdup(query, GFP_KERNEL);
    pattern_copy = kstrdup(pattern, GFP_KERNEL);
    
    if (!query_copy || !pattern_copy) {
        kfree(query_copy);
        kfree(pattern_copy);
        return false;
    }
    
    if (!case_sensitive) {
        qdk_str_to_upper(query_copy);
        qdk_str_to_upper(pattern_copy);
    }
    
    found = strstr(query_copy, pattern_copy);
    if (found)
        result = true;
    
    kfree(query_copy);
    kfree(pattern_copy);
    
    return result;
}

/*
 * Query Type Detection
 */

static enum qdk_query_type qdk_detect_query_type(const char *query)
{
    char *query_upper;
    enum qdk_query_type type = QDK_QUERY_UNKNOWN;
    
    query_upper = kstrdup(query, GFP_KERNEL);
    if (!query_upper)
        return QDK_QUERY_UNKNOWN;
    
    qdk_str_to_upper(query_upper);
    
    // Skip whitespace
    while (*query_upper && isspace(*query_upper))
        query_upper++;
    
    if (strncmp(query_upper, "SELECT", 6) == 0)
        type = QDK_QUERY_SELECT;
    else if (strncmp(query_upper, "INSERT", 6) == 0)
        type = QDK_QUERY_INSERT;
    else if (strncmp(query_upper, "UPDATE", 6) == 0)
        type = QDK_QUERY_UPDATE;
    else if (strncmp(query_upper, "DELETE", 6) == 0)
        type = QDK_QUERY_DELETE;
    else if (strncmp(query_upper, "CREATE", 6) == 0)
        type = QDK_QUERY_CREATE;
    else if (strncmp(query_upper, "DROP", 4) == 0)
        type = QDK_QUERY_DROP;
    else if (strncmp(query_upper, "ALTER", 5) == 0)
        type = QDK_QUERY_ALTER;
    else if (strncmp(query_upper, "GRANT", 5) == 0 ||
             strncmp(query_upper, "REVOKE", 6) == 0 ||
             strncmp(query_upper, "FLUSH", 5) == 0)
        type = QDK_QUERY_ADMIN;
    
    kfree(query_upper - (query_upper - query));
    return type;
}

/*
 * SQL Injection Detection
 */

static enum qdk_threat_level qdk_detect_sql_injection(const char *query)
{
    int i;
    enum qdk_threat_level max_threat = QDK_THREAT_NONE;
    
    // Check against known injection patterns
    for (i = 0; sql_injection_patterns[i].pattern != NULL; i++) {
        if (qdk_contains_pattern(query, sql_injection_patterns[i].pattern,
                                sql_injection_patterns[i].case_sensitive)) {
            
            if (sql_injection_patterns[i].threat_level > max_threat) {
                max_threat = sql_injection_patterns[i].threat_level;
            }
            
            QDK_LOG_WARNING("Detected SQL injection pattern: %s (%s)",
                           sql_injection_patterns[i].pattern,
                           sql_injection_patterns[i].description);
        }
    }
    
    // Additional heuristics
    // Check for multiple quotes
    int quote_count = 0;
    const char *p = query;
    while ((p = strchr(p, '\'')) != NULL) {
        quote_count++;
        p++;
    }
    
    if (quote_count > 4) {
        max_threat = max(max_threat, QDK_THREAT_MEDIUM);
        QDK_LOG_WARNING("Suspicious number of quotes in query: %d", quote_count);
    }
    
    // Check for dangerous keyword combinations
    for (i = 0; dangerous_keywords[i] != NULL; i++) {
        if (qdk_contains_pattern(query, dangerous_keywords[i], false)) {
            max_threat = max(max_threat, QDK_THREAT_HIGH);
            QDK_LOG_WARNING("Dangerous keyword detected: %s", dangerous_keywords[i]);
        }
    }
    
    return max_threat;
}

/*
 * Table Access Control
 */

static struct qdk_table_permission *qdk_find_table_permission(const char *table_name)
{
    struct qdk_table_permission *perm;
    u32 hash = jhash(table_name, strlen(table_name), 0);
    
    hash_for_each_possible(db_guardian.table_permissions, perm, hash_node, hash) {
        if (strcmp(perm->table_name, table_name) == 0) {
            return perm;
        }
    }
    return NULL;
}

static int qdk_check_table_access(const char *query, enum qdk_query_type query_type,
                                 enum qdk_user_role user_role)
{
    int i;
    char *table_name;
    struct qdk_table_permission *perm;
    enum qdk_user_role required_role = QDK_ROLE_GUEST;
    
    // Check protected system tables
    for (i = 0; protected_tables[i] != NULL; i++) {
        if (qdk_contains_pattern(query, protected_tables[i], false)) {
            if (user_role < QDK_ROLE_ADMIN) {
                QDK_LOG_WARNING("Attempted access to protected table: %s", 
                               protected_tables[i]);
                atomic64_inc(&db_guardian.stats.unauthorized_table_access);
                return -EACCES;
            }
        }
    }
    
    // Extract table name from query (simplified)
    // In a production system, this would use a proper SQL parser
    
    // For now, check against known permission rules
    // This is a placeholder for more sophisticated table extraction
    
    return 0;  // Allow for now
}

/*
 * Main Database Query Validation
 */

int qdk_db_validate_query(const char *query, enum qdk_user_role role)
{
    enum qdk_query_type query_type;
    enum qdk_threat_level threat_level;
    unsigned long flags;
    int ret = 0;
    
    if (!db_guardian.guardian_active) {
        return 0;  // Guardian disabled, allow all
    }
    
    if (!query || strlen(query) == 0) {
        QDK_LOG_WARNING("Empty query received");
        return -EINVAL;
    }
    
    if (strlen(query) > QDK_MAX_QUERY_LENGTH) {
        QDK_LOG_WARNING("Query too long: %zu bytes", strlen(query));
        atomic64_inc(&db_guardian.stats.blocked_queries);
        return -E2BIG;
    }
    
    mutex_lock(&db_guardian.guardian_mutex);
    atomic64_inc(&db_guardian.stats.total_queries);
    
    // Detect query type
    query_type = qdk_detect_query_type(query);
    
    // Update statistics
    spin_lock_irqsave(&db_guardian.stats.stats_lock, flags);
    switch (query_type) {
        case QDK_QUERY_SELECT:
            atomic64_inc(&db_guardian.stats.select_queries);
            break;
        case QDK_QUERY_INSERT:
            atomic64_inc(&db_guardian.stats.insert_queries);
            break;
        case QDK_QUERY_UPDATE:
            atomic64_inc(&db_guardian.stats.update_queries);
            break;
        case QDK_QUERY_DELETE:
            atomic64_inc(&db_guardian.stats.delete_queries);
            break;
        case QDK_QUERY_ADMIN:
        case QDK_QUERY_CREATE:
        case QDK_QUERY_DROP:
        case QDK_QUERY_ALTER:
            atomic64_inc(&db_guardian.stats.admin_queries);
            break;
    }
    spin_unlock_irqrestore(&db_guardian.stats.stats_lock, flags);
    
    // Check SQL injection
    threat_level = qdk_detect_sql_injection(query);
    if (threat_level >= QDK_THREAT_HIGH) {
        atomic64_inc(&db_guardian.stats.sql_injection_attempts);
        atomic64_inc(&db_guardian.stats.blocked_queries);
        ret = -EACCES;
        QDK_LOG_ERROR("SQL injection attempt blocked (threat level: %d)", threat_level);
        goto validation_complete;
    }
    
    // Role-based query type restrictions
    switch (query_type) {
        case QDK_QUERY_SELECT:
            // All authenticated users can SELECT
            if (role < QDK_ROLE_GUEST) {
                ret = -EACCES;
                goto access_denied;
            }
            break;
            
        case QDK_QUERY_INSERT:
        case QDK_QUERY_UPDATE:
            // Users and above can INSERT/UPDATE
            if (role < QDK_ROLE_USER) {
                ret = -EACCES;
                goto access_denied;
            }
            break;
            
        case QDK_QUERY_DELETE:
            // Admin and above for DELETE
            if (role < QDK_ROLE_ADMIN) {
                ret = -EACCES;
                goto access_denied;
            }
            break;
            
        case QDK_QUERY_CREATE:
        case QDK_QUERY_DROP:
        case QDK_QUERY_ALTER:
        case QDK_QUERY_ADMIN:
            // Root only for structural changes
            if (role < QDK_ROLE_ROOT) {
                ret = -EACCES;
                goto access_denied;
            }
            break;
            
        default:
            // Unknown query types are blocked in strict mode
            if (db_guardian.strict_mode) {
                ret = -EACCES;
                QDK_LOG_WARNING("Unknown query type blocked in strict mode");
                goto access_denied;
            }
    }
    
    // Check table-specific access permissions
    ret = qdk_check_table_access(query, query_type, role);
    if (ret != 0) {
        goto access_denied;
    }
    
    // Audit logging if enabled
    if (db_guardian.audit_mode) {
        QDK_LOG_INFO("DB Query (Role:%s): %s", QDK_ROLE_NAME(role), 
                    strlen(query) > 100 ? "QUERY_TOO_LONG_TO_LOG" : query);
    }
    
    goto validation_complete;
    
access_denied:
    atomic64_inc(&db_guardian.stats.blocked_queries);
    QDK_LOG_WARNING("Database query blocked (Role:%s, Type:%d): %s", 
                   QDK_ROLE_NAME(role), query_type,
                   strlen(query) > 100 ? "QUERY_TOO_LONG_TO_LOG" : query);
    
validation_complete:
    mutex_unlock(&db_guardian.guardian_mutex);
    return ret;
}

/*
 * Table-specific access check
 */

int qdk_db_check_table_access(const char *table, enum qdk_user_role role,
                             const char *operation)
{
    struct qdk_table_permission *perm;
    enum qdk_user_role required_role = QDK_ROLE_GUEST;
    
    if (!db_guardian.guardian_active)
        return 0;
    
    perm = qdk_find_table_permission(table);
    if (perm) {
        if (strcmp(operation, "SELECT") == 0)
            required_role = perm->min_role_select;
        else if (strcmp(operation, "INSERT") == 0)
            required_role = perm->min_role_insert;
        else if (strcmp(operation, "UPDATE") == 0)
            required_role = perm->min_role_update;
        else if (strcmp(operation, "DELETE") == 0)
            required_role = perm->min_role_delete;
        
        if (role < required_role) {
            QDK_LOG_WARNING("Insufficient role for table access: %s.%s (have:%s, need:%s)",
                           table, operation, QDK_ROLE_NAME(role), 
                           QDK_ROLE_NAME(required_role));
            return -EACCES;
        }
    }
    
    return 0;
}

/*
 * Access logging
 */

void qdk_db_log_access(const char *query, enum qdk_user_role role, bool allowed)
{
    static DEFINE_RATELIMIT_STATE(db_ratelimit, 60*HZ, 20);
    
    if (__ratelimit(&db_ratelimit)) {
        QDK_LOG_INFO("DB Access [%s] Role:%s Query:%s",
                    allowed ? "ALLOW" : "DENY", 
                    QDK_ROLE_NAME(role),
                    strlen(query) > 80 ? "TRUNCATED" : query);
    }
}

/*
 * Proc filesystem interface
 */

static int qdk_db_proc_show(struct seq_file *m, void *v)
{
    seq_printf(m, "QDK Database Guardian Status:\n");
    seq_printf(m, "Guardian Active: %s\n", db_guardian.guardian_active ? "YES" : "NO");
    seq_printf(m, "Strict Mode: %s\n", db_guardian.strict_mode ? "YES" : "NO");
    seq_printf(m, "Audit Mode: %s\n", db_guardian.audit_mode ? "YES" : "NO");
    seq_printf(m, "\nStatistics:\n");
    seq_printf(m, "Total Queries: %lld\n", atomic64_read(&db_guardian.stats.total_queries));
    seq_printf(m, "Blocked Queries: %lld\n", atomic64_read(&db_guardian.stats.blocked_queries));
    seq_printf(m, "SELECT Queries: %lld\n", atomic64_read(&db_guardian.stats.select_queries));
    seq_printf(m, "INSERT Queries: %lld\n", atomic64_read(&db_guardian.stats.insert_queries));
    seq_printf(m, "UPDATE Queries: %lld\n", atomic64_read(&db_guardian.stats.update_queries));
    seq_printf(m, "DELETE Queries: %lld\n", atomic64_read(&db_guardian.stats.delete_queries));
    seq_printf(m, "ADMIN Queries: %lld\n", atomic64_read(&db_guardian.stats.admin_queries));
    seq_printf(m, "SQL Injection Attempts: %lld\n", atomic64_read(&db_guardian.stats.sql_injection_attempts));
    seq_printf(m, "Unauthorized Table Access: %lld\n", atomic64_read(&db_guardian.stats.unauthorized_table_access));
    
    return 0;
}

static int qdk_db_proc_open(struct inode *inode, struct file *file)
{
    return single_open(file, qdk_db_proc_show, NULL);
}

static const struct proc_ops qdk_db_proc_ops = {
    .proc_open = qdk_db_proc_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/*
 * Initialize Database Guardian
 */

int qdk_db_guardian_init(void)
{
    QDK_LOG_INFO("Initializing Database Guardian");
    
    // Initialize guardian state
    memset(&db_guardian, 0, sizeof(db_guardian));
    hash_init(db_guardian.table_permissions);
    mutex_init(&db_guardian.guardian_mutex);
    spin_lock_init(&db_guardian.stats.stats_lock);
    
    // Initialize statistics
    atomic64_set(&db_guardian.stats.total_queries, 0);
    atomic64_set(&db_guardian.stats.blocked_queries, 0);
    atomic64_set(&db_guardian.stats.select_queries, 0);
    atomic64_set(&db_guardian.stats.insert_queries, 0);
    atomic64_set(&db_guardian.stats.update_queries, 0);
    atomic64_set(&db_guardian.stats.delete_queries, 0);
    atomic64_set(&db_guardian.stats.admin_queries, 0);
    atomic64_set(&db_guardian.stats.sql_injection_attempts, 0);
    atomic64_set(&db_guardian.stats.unauthorized_table_access, 0);
    
    // Configuration
    db_guardian.guardian_active = true;
    db_guardian.strict_mode = true;
    db_guardian.audit_mode = true;
    
    ktime_get_real_ts64(&db_guardian.guardian_start_time);
    
    // Create proc entry
    proc_create("qdk_db_guardian", 0400, NULL, &qdk_db_proc_ops);
    
    QDK_LOG_INFO("Database Guardian initialized");
    QDK_LOG_INFO("Configuration: Active=%s, Strict=%s, Audit=%s",
                db_guardian.guardian_active ? "YES" : "NO",
                db_guardian.strict_mode ? "YES" : "NO",
                db_guardian.audit_mode ? "YES" : "NO");
    
    return 0;
}

/*
 * Cleanup Database Guardian
 */

void qdk_db_guardian_exit(void)
{
    QDK_LOG_INFO("Database Guardian shutdown");
    
    db_guardian.guardian_active = false;
    
    remove_proc_entry("qdk_db_guardian", NULL);
    
    QDK_LOG_INFO("DB Guardian final stats - Total: %lld, Blocked: %lld, Injection attempts: %lld",
                atomic64_read(&db_guardian.stats.total_queries),
                atomic64_read(&db_guardian.stats.blocked_queries),
                atomic64_read(&db_guardian.stats.sql_injection_attempts));
}

EXPORT_SYMBOL(qdk_db_validate_query);
EXPORT_SYMBOL(qdk_db_check_table_access);
EXPORT_SYMBOL(qdk_db_log_access);
EXPORT_SYMBOL(qdk_db_guardian_init);
EXPORT_SYMBOL(qdk_db_guardian_exit);