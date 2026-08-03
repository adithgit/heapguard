#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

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

static int tracking_enabled = 0;
static int strict_mode = 0;
static long page_size = 4096;

static alloc_record *buckets[NUM_BUCKETS];
static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;

static alloc_record *quarantine[QUARANTINE_CAPACITY];
static size_t quarantine_next = 0;
static pthread_mutex_t quarantine_lock = PTHREAD_MUTEX_INITIALIZER;

static strict_record strict_table[MAX_STRICT_ALLOCS];
static size_t strict_table_count = 0;
static pthread_mutex_t strict_table_lock = PTHREAD_MUTEX_INITIALIZER;

static struct sigaction old_sigsegv_action;

static void *(*real_malloc)(size_t) = NULL;
static void (*real_free)(void *) = NULL;
static void *(*real_calloc)(size_t, size_t) = NULL;
static void *(*real_realloc)(void *, size_t) = NULL;

/* dlsym() itself needs scratch memory on some libcs, and it resolves calloc
 * before real_calloc is set. Serve those bootstrap calls from a static pool
 * instead of recursing into our own calloc(). */
static __thread int initializing = 0;
#define BOOTSTRAP_POOL_SIZE 8192
static char bootstrap_pool[BOOTSTRAP_POOL_SIZE];
static size_t bootstrap_used = 0;

static void *bootstrap_calloc(size_t nmemb, size_t size) {
    size_t total = nmemb * size;
    total = (total + 15) & ~((size_t)15);
    if (bootstrap_used + total > BOOTSTRAP_POOL_SIZE) {
        const char msg[] = "heapguard: bootstrap pool exhausted\n";
        write(2, msg, sizeof(msg) - 1);
        _exit(1);
    }
    void *p = bootstrap_pool + bootstrap_used;
    bootstrap_used += total;
    memset(p, 0, total);
    return p;
}

static void init_real_functions(void) {
    if (real_malloc != NULL) return;
    initializing = 1;
    real_malloc = dlsym(RTLD_NEXT, "malloc");
    real_free = dlsym(RTLD_NEXT, "free");
    real_calloc = dlsym(RTLD_NEXT, "calloc");
    real_realloc = dlsym(RTLD_NEXT, "realloc");
    initializing = 0;
}

/* --- backtraces --------------------------------------------------------- */

/* glibc's backtrace() can call malloc() internally (to cache unwind info on
 * first use per thread). Since our malloc() calls capture_backtrace(), an
 * unguarded call here recurses into backtrace() forever and blows the
 * stack. This flag breaks the cycle: the reentrant call just gets an empty
 * trace instead of recursing. */
static __thread int capturing_backtrace = 0;

/* setenv()/unsetenv() around the popen() calls below internally call
 * malloc() too (glibc's __add_to_environ growing the environ array). Same
 * false-positive-leak problem, same fix: mark allocations made while this
 * flag is set as internal. */
static __thread int adjusting_env = 0;

static void capture_backtrace(backtrace_info *bt) {
    if (capturing_backtrace) {
        bt->depth = 0;
        return;
    }
    capturing_backtrace = 1;
    bt->depth = backtrace(bt->frames, MAX_BT_FRAMES);
    capturing_backtrace = 0;
}

static void strip_newline(char *s) {
    size_t len = strlen(s);
    if (len > 0 && s[len - 1] == '\n') {
        s[len - 1] = '\0';
    }
}

/* Resolves each frame to a function name + file:line via addr2line, which
 * needs the target binary compiled with -g. Frames inside libguard.so
 * itself (our own malloc/free plumbing) are skipped. This forks a
 * subprocess per frame - fine for a debugging tool, not for a hot path. */
static void print_backtrace(const backtrace_info *bt) {
    /* popen() forks /bin/sh before it even runs the addr2line command, and
     * that shell inherits our full environment - including LD_PRELOAD - so
     * it loads libguard.so into itself too. Unset it around the popen
     * calls so children never inherit it in the first place. */
    char saved_preload[256] = {0};
    int had_preload = 0;
    const char *existing = getenv("LD_PRELOAD");
    if (existing != NULL) {
        strncpy(saved_preload, existing, sizeof(saved_preload) - 1);
        had_preload = 1;
        adjusting_env = 1;
        unsetenv("LD_PRELOAD");
        adjusting_env = 0;
    }

    for (int i = 0; i < bt->depth; i++) {
        void *addr = bt->frames[i];
        Dl_info info;

        if (!dladdr(addr, &info) || info.dli_fname == NULL) {
            fprintf(stderr, "    [%p]\n", addr);
            continue;
        }
        if (strstr(info.dli_fname, "libguard.so") != NULL) {
            continue;
        }

        uintptr_t offset = (uintptr_t)addr - (uintptr_t)info.dli_fbase;
        char cmd[600];
        /* LD_PRELOAD= clears it for this one subprocess - otherwise
         * addr2line itself inherits our malloc/free interposition and
         * crashes, since it's not a program we're meant to be wrapping. */
        snprintf(cmd, sizeof(cmd), "LD_PRELOAD= addr2line -f -C -e \"%s\" 0x%lx 2>/dev/null",
            info.dli_fname, (unsigned long)offset);

        char func[256] = "??";
        char loc[256] = "??";
        FILE *fp = popen(cmd, "r");
        if (fp != NULL) {
            if (fgets(func, sizeof(func), fp) != NULL) strip_newline(func);
            if (fgets(loc, sizeof(loc), fp) != NULL) strip_newline(loc);
            pclose(fp);
        }
        fprintf(stderr, "    at %s (%s) [%p]\n", func, loc, addr);
    }

    if (had_preload) {
        adjusting_env = 1;
        setenv("LD_PRELOAD", saved_preload, 1);
        adjusting_env = 0;
    }
}

/* --- redzone-mode tracking table ---------------------------------------- */

static size_t hash_ptr(void *p) {
    return ((uintptr_t)p >> 4) % NUM_BUCKETS;
}

static void table_insert(void *base_ptr, void *user_ptr, size_t user_size) {
    alloc_record *rec = real_malloc(sizeof(alloc_record));
    rec->base_ptr = base_ptr;
    rec->user_ptr = user_ptr;
    rec->user_size = user_size;
    rec->freed = 0;
    /* Also internal if this allocation is happening reentrantly from
     * inside backtrace() itself (its one-time internal unwind-info cache,
     * lazily built on first use) - same false-positive-leak problem as
     * the pre-tracking case, just triggered later, on first real use. */
    rec->internal = !tracking_enabled || capturing_backtrace || adjusting_env;
    if (tracking_enabled) {
        capture_backtrace(&rec->alloc_bt);
    } else {
        /* backtrace() is unsafe to call this early - we're still inside
         * our own constructor's libc warm-up allocation, before the
         * process has finished starting up. These records are internal
         * anyway and never get a backtrace printed. */
        rec->alloc_bt.depth = 0;
    }

    size_t h = hash_ptr(user_ptr);
    pthread_mutex_lock(&table_lock);
    rec->next = buckets[h];
    buckets[h] = rec;
    pthread_mutex_unlock(&table_lock);
}

static alloc_record *table_lookup(void *user_ptr) {
    size_t h = hash_ptr(user_ptr);
    pthread_mutex_lock(&table_lock);
    alloc_record *rec = buckets[h];
    while (rec != NULL) {
        if (rec->user_ptr == user_ptr) break;
        rec = rec->next;
    }
    pthread_mutex_unlock(&table_lock);
    return rec;
}

static void report_overflow(alloc_record *rec, const char *where) {
    fprintf(stderr,
        "heapguard: HEAP BUFFER OVERFLOW detected at %s\n"
        "  allocation: %p, size %zu bytes\n"
        "  allocated at:\n",
        where, rec->user_ptr, rec->user_size);
    print_backtrace(&rec->alloc_bt);
    fflush(stderr);
}

static void check_redzones(alloc_record *rec, const char *where) {
    unsigned char *front = (unsigned char *)rec->user_ptr - REDZONE_SIZE;
    unsigned char *back = (unsigned char *)rec->user_ptr + rec->user_size;

    for (size_t i = 0; i < REDZONE_SIZE; i++) {
        if (front[i] != REDZONE_BYTE || back[i] != REDZONE_BYTE) {
            report_overflow(rec, where);
            return;
        }
    }
}

static void quarantine_release(alloc_record *rec) {
    unsigned char *data = (unsigned char *)rec->user_ptr;
    for (size_t i = 0; i < rec->user_size; i++) {
        if (data[i] != POISON_BYTE) {
            fprintf(stderr,
                "heapguard: USE AFTER FREE detected: write to freed block %p, size %zu bytes\n"
                "  allocated at:\n",
                rec->user_ptr, rec->user_size);
            print_backtrace(&rec->alloc_bt);
            fflush(stderr);
            break;
        }
    }
    real_free(rec->base_ptr);
}

static void quarantine_push(alloc_record *rec) {
    alloc_record *evicted;

    pthread_mutex_lock(&quarantine_lock);
    evicted = quarantine[quarantine_next];
    quarantine[quarantine_next] = rec;
    quarantine_next = (quarantine_next + 1) % QUARANTINE_CAPACITY;
    pthread_mutex_unlock(&quarantine_lock);

    if (evicted != NULL) {
        quarantine_release(evicted);
    }
}

/* --- strict-mode (guard-page) tracking table ---------------------------- */

static void strict_table_insert(void *mmap_base, size_t mmap_len, void *user_ptr, size_t user_size) {
    /* Captured before taking the lock: if this call is itself a reentrant
     * allocation from inside backtrace()'s own internals, a nested
     * strict_malloc() would try to take strict_table_lock again from the
     * same thread and deadlock on this non-recursive mutex. */
    int internal = !tracking_enabled || capturing_backtrace || adjusting_env;
    backtrace_info bt;
    capture_backtrace(&bt);

    pthread_mutex_lock(&strict_table_lock);
    if (strict_table_count >= MAX_STRICT_ALLOCS) {
        pthread_mutex_unlock(&strict_table_lock);
        const char msg[] = "heapguard: strict-mode allocation table full, this block is untracked\n";
        write(2, msg, sizeof(msg) - 1);
        return;
    }
    strict_record *rec = &strict_table[strict_table_count++];
    rec->mmap_base = mmap_base;
    rec->mmap_len = mmap_len;
    rec->user_ptr = user_ptr;
    rec->user_size = user_size;
    rec->active = 1;
    rec->internal = internal;
    rec->alloc_bt = bt;
    pthread_mutex_unlock(&strict_table_lock);
}

/* After munmap() in strict_free(), the kernel is free to hand that exact
 * virtual address straight back out to the next mmap() call - and it
 * often does, for same-size requests. So more than one table entry can
 * share a user_ptr: old (inactive) ones from a previous life of that
 * address, plus at most one current (active) one. An active match is
 * always the real answer; only fall back to the newest inactive match
 * (for double-free reporting) if there is no active one. */
static strict_record *strict_table_lookup_by_ptr(void *user_ptr) {
    strict_record *inactive_match = NULL;
    pthread_mutex_lock(&strict_table_lock);
    for (size_t i = 0; i < strict_table_count; i++) {
        if (strict_table[i].user_ptr == user_ptr) {
            if (strict_table[i].active) {
                pthread_mutex_unlock(&strict_table_lock);
                return &strict_table[i];
            }
            inactive_match = &strict_table[i];
        }
    }
    pthread_mutex_unlock(&strict_table_lock);
    return inactive_match;
}

/* Unlocked on purpose: this runs from inside the SIGSEGV handler, and
 * taking strict_table_lock here risks deadlock if the fault interrupted
 * code that already held it. Acceptable for a single-purpose debug tool;
 * a production-grade handler would need a signal-safe design.
 *
 * Same address-reuse ambiguity as strict_table_lookup_by_ptr above: prefer
 * an active range match over a stale inactive one. */
static strict_record *strict_table_lookup_by_addr(void *addr) {
    uintptr_t a = (uintptr_t)addr;
    strict_record *inactive_match = NULL;
    for (size_t i = 0; i < strict_table_count; i++) {
        strict_record *rec = &strict_table[i];
        uintptr_t base = (uintptr_t)rec->mmap_base;
        if (a >= base && a < base + rec->mmap_len) {
            if (rec->active) return rec;
            inactive_match = rec;
        }
    }
    return inactive_match;
}

static void *strict_malloc(size_t size) {
    size_t data_pages = ((size_t)size + (size_t)page_size - 1) / (size_t)page_size;
    if (data_pages == 0) data_pages = 1;
    size_t data_region = data_pages * (size_t)page_size;
    size_t mmap_len = data_region + (size_t)page_size;

    void *base = mmap(NULL, mmap_len, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;

    unsigned char *guard_page = (unsigned char *)base + data_region;
    if (mprotect(guard_page, (size_t)page_size, PROT_NONE) != 0) {
        munmap(base, mmap_len);
        return NULL;
    }

    /* Right-align the user's data so it butts up exactly against the guard
     * page - an overflow of even one byte immediately touches unmapped
     * memory instead of waiting to be noticed on the next free(). */
    unsigned char *user_ptr = guard_page - size;

    strict_table_insert(base, mmap_len, user_ptr, size);
    return user_ptr;
}

static void strict_free(void *ptr) {
    strict_record *rec = strict_table_lookup_by_ptr(ptr);
    if (rec == NULL) {
        real_free(ptr);
        return;
    }
    if (!rec->active) {
        fprintf(stderr, "heapguard: DOUBLE FREE detected: %p\n", ptr);
        fflush(stderr);
        return;
    }
    rec->active = 0;
    munmap(rec->mmap_base, rec->mmap_len);
}

/* --- leak reporting ------------------------------------------------------ */

static void report_leaks(void) {
    size_t leak_count = 0;
    size_t leak_bytes = 0;

    for (size_t i = 0; i < NUM_BUCKETS; i++) {
        alloc_record *rec = buckets[i];
        while (rec != NULL) {
            if (!rec->freed && !rec->internal) {
                fprintf(stderr, "heapguard: LEAK: %p, size %zu bytes\n  allocated at:\n",
                    rec->user_ptr, rec->user_size);
                print_backtrace(&rec->alloc_bt);
                leak_count++;
                leak_bytes += rec->user_size;
            }
            rec = rec->next;
        }
    }

    for (size_t i = 0; i < strict_table_count; i++) {
        strict_record *rec = &strict_table[i];
        if (rec->active && !rec->internal) {
            fprintf(stderr, "heapguard: LEAK: %p, size %zu bytes\n  allocated at:\n",
                rec->user_ptr, rec->user_size);
            print_backtrace(&rec->alloc_bt);
            leak_count++;
            leak_bytes += rec->user_size;
        }
    }

    if (leak_count > 0) {
        fprintf(stderr, "heapguard: %zu leak(s), %zu byte(s) total\n",
            leak_count, leak_bytes);
    } else {
        fprintf(stderr, "heapguard: no leaks detected\n");
    }
    fflush(stderr);
}

/* --- SIGSEGV handler (strict mode) --------------------------------------- */

static void heapguard_segv_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    (void)ucontext;
    void *fault_addr = info->si_addr;

    char msg[160];
    int n = snprintf(msg, sizeof(msg), "\nheapguard: SEGFAULT at %p\n", fault_addr);
    write(2, msg, (size_t)n);

    strict_record *rec = strict_table_lookup_by_addr(fault_addr);
    if (rec != NULL) {
        if (rec->active) {
            n = snprintf(msg, sizeof(msg),
                "heapguard: HEAP BUFFER OVERFLOW (guard page) on a %zu-byte allocation at %p\n",
                rec->user_size, rec->user_ptr);
        } else {
            n = snprintf(msg, sizeof(msg),
                "heapguard: possible USE AFTER FREE: fault inside a freed %zu-byte allocation at %p\n",
                rec->user_size, rec->user_ptr);
        }
        write(2, msg, (size_t)n);
        fprintf(stderr, "  allocated at:\n");
        print_backtrace(&rec->alloc_bt);
    } else {
        const char unk[] = "heapguard: fault not inside a tracked heapguard allocation\n";
        write(2, unk, sizeof(unk) - 1);
    }

    fprintf(stderr, "  fault occurred at:\n");
    backtrace_info fault_bt;
    capture_backtrace(&fault_bt);
    print_backtrace(&fault_bt);
    fflush(stderr);

    /* Restore the original handler and re-raise so the process terminates
     * (or an attached debugger takes over) the normal way, now that we've
     * printed our diagnosis first. */
    sigaction(SIGSEGV, &old_sigsegv_action, NULL);
    raise(SIGSEGV);
}

static void install_segv_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = heapguard_segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &old_sigsegv_action);
}

/* --- startup -------------------------------------------------------------- */

static void warm_up_libc(void) {
    /* setvbuf allocates stdout's internal buffer immediately, unlike a
     * lazy first fprintf/fflush. Do this now, while tracking is off, so
     * it isn't later misreported as a leak. */
    setvbuf(stdout, NULL, _IOFBF, BUFSIZ);
}

__attribute__((constructor))
static void heapguard_init(void) {
    init_real_functions();
    warm_up_libc();

    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) page_size = ps;

    const char *mode = getenv("HEAPGUARD_MODE");
    if (mode != NULL && strcmp(mode, "strict") == 0) {
        strict_mode = 1;
    }
    install_segv_handler();

    tracking_enabled = 1;
    atexit(report_leaks);
}

/* --- public allocator entry points ---------------------------------------- */

void *malloc(size_t size) {
    init_real_functions();

    if (strict_mode) return strict_malloc(size);

    size_t total = size + 2 * REDZONE_SIZE;
    unsigned char *base = real_malloc(total);
    if (base == NULL) return NULL;

    memset(base, REDZONE_BYTE, REDZONE_SIZE);
    memset(base + REDZONE_SIZE + size, REDZONE_BYTE, REDZONE_SIZE);

    void *user_ptr = base + REDZONE_SIZE;
    table_insert(base, user_ptr, size);
    return user_ptr;
}

void *calloc(size_t nmemb, size_t size) {
    if (real_calloc == NULL) {
        if (initializing) {
            return bootstrap_calloc(nmemb, size);
        }
        init_real_functions();
    }

    if (nmemb != 0 && size > (size_t)-1 / nmemb) {
        return NULL; /* would overflow */
    }
    size_t user_size = nmemb * size;

    if (strict_mode) {
        /* mmap'd anonymous pages are zero-filled by the kernel already. */
        return strict_malloc(user_size);
    }

    size_t total = user_size + 2 * REDZONE_SIZE;
    unsigned char *base = real_malloc(total);
    if (base == NULL) return NULL;

    memset(base, REDZONE_BYTE, REDZONE_SIZE);
    memset(base + REDZONE_SIZE, 0, user_size);
    memset(base + REDZONE_SIZE + user_size, REDZONE_BYTE, REDZONE_SIZE);

    void *user_ptr = base + REDZONE_SIZE;
    table_insert(base, user_ptr, user_size);
    return user_ptr;
}

void *realloc(void *ptr, size_t size) {
    init_real_functions();

    if (ptr == NULL) return malloc(size);

    if (strict_mode) {
        strict_record *rec = strict_table_lookup_by_ptr(ptr);
        if (rec == NULL) return real_realloc(ptr, size);
        if (!rec->active) {
            fprintf(stderr, "heapguard: DOUBLE FREE detected via realloc: %p\n", ptr);
            fflush(stderr);
            return NULL;
        }
        void *new_ptr = strict_malloc(size);
        if (new_ptr == NULL) return NULL;
        size_t copy_size = rec->user_size < size ? rec->user_size : size;
        memcpy(new_ptr, ptr, copy_size);
        strict_free(ptr);
        return new_ptr;
    }

    alloc_record *rec = table_lookup(ptr);
    if (rec == NULL) {
        /* not one of ours (e.g. allocated before we loaded) - fall back */
        return real_realloc(ptr, size);
    }

    check_redzones(rec, "realloc");

    void *new_ptr = malloc(size);
    if (new_ptr == NULL) return NULL;

    size_t copy_size = rec->user_size < size ? rec->user_size : size;
    memcpy(new_ptr, ptr, copy_size);

    free(ptr);
    return new_ptr;
}

void free(void *ptr) {
    init_real_functions();

    if (ptr == NULL) return;

    if (strict_mode) {
        strict_free(ptr);
        return;
    }

    alloc_record *rec = table_lookup(ptr);
    if (rec == NULL) {
        /* not one of ours - pass straight through */
        real_free(ptr);
        return;
    }

    if (rec->freed) {
        fprintf(stderr,
            "heapguard: DOUBLE FREE detected: %p\n  allocated at:\n", ptr);
        print_backtrace(&rec->alloc_bt);
        fflush(stderr);
        return;
    }

    check_redzones(rec, "free");
    rec->freed = 1;
    memset(rec->user_ptr, POISON_BYTE, rec->user_size);
    quarantine_push(rec);
}
