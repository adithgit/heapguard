#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>

#include "heapguard_internal.h"

void *(*real_malloc)(size_t) = NULL;
void (*real_free)(void *) = NULL;
void *(*real_calloc)(size_t, size_t) = NULL;
void *(*real_realloc)(void *, size_t) = NULL;

/* dlsym() itself needs scratch memory on some libcs, and it resolves calloc
 * before real_calloc is set. Serve those bootstrap calls from a static pool
 * instead of recursing into our own calloc(). */
__thread int initializing = 0;
#define BOOTSTRAP_POOL_SIZE 8192
static char bootstrap_pool[BOOTSTRAP_POOL_SIZE];
static size_t bootstrap_used = 0;

void *bootstrap_calloc(size_t nmemb, size_t size) {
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

void init_real_functions(void) {
    if (real_malloc != NULL) return;
    initializing = 1;
    real_malloc = dlsym(RTLD_NEXT, "malloc");
    real_free = dlsym(RTLD_NEXT, "free");
    real_calloc = dlsym(RTLD_NEXT, "calloc");
    real_realloc = dlsym(RTLD_NEXT, "realloc");
    initializing = 0;
}
