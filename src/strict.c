#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "heapguard_internal.h"

static long page_size = 4096;

strict_record strict_table[MAX_STRICT_ALLOCS];
size_t strict_table_count = 0;
pthread_mutex_t strict_table_lock = PTHREAD_MUTEX_INITIALIZER;

static struct sigaction old_sigsegv_action;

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
strict_record *strict_table_lookup_by_ptr(void *user_ptr) {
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

void *strict_malloc(size_t size) {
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

void strict_free(void *ptr) {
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

/* Runs unconditionally at startup, regardless of HEAPGUARD_MODE - the
 * SIGSEGV handler doubles as a generic crash reporter even in redzone
 * mode, not just strict mode's guard-page faults. */
void strict_init(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) page_size = ps;
    install_segv_handler();
}
