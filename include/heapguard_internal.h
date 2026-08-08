#ifndef HEAPGUARD_INTERNAL_H
#define HEAPGUARD_INTERNAL_H

#include <pthread.h>
#include <stddef.h>

#define REDZONE_SIZE 16
#define REDZONE_BYTE 0xFD
#define POISON_BYTE 0xDD
#define NUM_BUCKETS 4096
#define QUARANTINE_CAPACITY 16
#define MAX_BT_FRAMES 16
#define MAX_STRICT_ALLOCS 4096

typedef struct {
    void *frames[MAX_BT_FRAMES];
    int depth;
} backtrace_info;

typedef struct alloc_record {
    void *base_ptr;   /* what the real allocator gave us */
    void *user_ptr;   /* what we handed back to the caller */
    size_t user_size;
    int freed;
    int internal;      /* allocated by libc/dynamic linker startup, not user code */
    backtrace_info alloc_bt;
    struct alloc_record *next;
} alloc_record;

/* One entry per live or historical strict-mode (guard-page) allocation.
 * Looked up by exact pointer on free(), and by address RANGE from inside
 * the SIGSEGV handler to identify which allocation a fault landed in. */
typedef struct {
    void *mmap_base;
    size_t mmap_len;
    void *user_ptr;
    size_t user_size;
    int active;
    int internal;
    backtrace_info alloc_bt;
} strict_record;

/* --- global state shared across modules ---------------------------------- */

extern int tracking_enabled;
extern int strict_mode;

extern void *(*real_malloc)(size_t);
extern void (*real_free)(void *);
extern void *(*real_calloc)(size_t, size_t);
extern void *(*real_realloc)(void *, size_t);
extern __thread int initializing;

/* Set while capture_backtrace()/print_backtrace() are doing their own
 * internal, reentrant allocations - see backtrace.c for why. Read by
 * redzone.c and strict.c when deciding if a record is "internal". */
extern __thread int capturing_backtrace;
extern __thread int adjusting_env;

extern alloc_record *buckets[NUM_BUCKETS];
extern pthread_mutex_t table_lock;

extern strict_record strict_table[MAX_STRICT_ALLOCS];
extern size_t strict_table_count;
extern pthread_mutex_t strict_table_lock;

/* --- init.c --------------------------------------------------------------- */

void init_real_functions(void);
void *bootstrap_calloc(size_t nmemb, size_t size);

/* --- backtrace.c ------------------------------------------------------------ */

void capture_backtrace(backtrace_info *bt);
void print_backtrace(const backtrace_info *bt);

/* --- redzone.c -------------------------------------------------------------- */

void table_insert(void *base_ptr, void *user_ptr, size_t user_size);
alloc_record *table_lookup(void *user_ptr);
void check_redzones(alloc_record *rec, const char *where);
void quarantine_push(alloc_record *rec);

/* --- strict.c --------------------------------------------------------------- */

void strict_init(void);
void *strict_malloc(size_t size);
void strict_free(void *ptr);
strict_record *strict_table_lookup_by_ptr(void *user_ptr);

/* --- leak.c ----------------------------------------------------------------- */

void report_leaks(void);

#endif
