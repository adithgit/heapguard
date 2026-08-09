#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "heapguard_internal.h"

int tracking_enabled = 0;
int strict_mode = 0;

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

    const char *mode = getenv("HEAPGUARD_MODE");
    if (mode != NULL && strcmp(mode, "strict") == 0) {
        strict_mode = 1;
    }
    strict_init();

    tracking_enabled = 1;
    atexit(report_leaks);
}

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
