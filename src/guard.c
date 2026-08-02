#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REDZONE_SIZE 16
#define REDZONE_BYTE 0xFD
#define POISON_BYTE 0xDD
#define NUM_BUCKETS 4096
#define QUARANTINE_CAPACITY 16

typedef struct alloc_record {
    void *base_ptr;   /* what the real allocator gave us */
    void *user_ptr;   /* what we handed back to the caller */
    size_t user_size;
    int freed;
    int internal;      /* allocated by libc/dynamic linker startup, not user code */
    struct alloc_record *next;
} alloc_record;

static int tracking_enabled = 0;

static alloc_record *buckets[NUM_BUCKETS];
static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;

static alloc_record *quarantine[QUARANTINE_CAPACITY];
static size_t quarantine_next = 0;
static pthread_mutex_t quarantine_lock = PTHREAD_MUTEX_INITIALIZER;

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

static size_t hash_ptr(void *p) {
    return ((uintptr_t)p >> 4) % NUM_BUCKETS;
}

static void table_insert(void *base_ptr, void *user_ptr, size_t user_size) {
    alloc_record *rec = real_malloc(sizeof(alloc_record));
    rec->base_ptr = base_ptr;
    rec->user_ptr = user_ptr;
    rec->user_size = user_size;
    rec->freed = 0;
    rec->internal = !tracking_enabled;

    size_t h = hash_ptr(user_ptr);
    pthread_mutex_lock(&table_lock);
    rec->next = buckets[h];
    buckets[h] = rec;
    pthread_mutex_unlock(&table_lock);
}

static alloc_record *table_lookup(void *user_ptr) {
    size_t h = hash_ptr(user_ptr);
    alloc_record *rec = buckets[h];
    while (rec != NULL) {
        if (rec->user_ptr == user_ptr) return rec;
        rec = rec->next;
    }
    return NULL;
}

static void report_overflow(alloc_record *rec, const char *where) {
    fprintf(stderr,
        "heapguard: HEAP BUFFER OVERFLOW detected at %s\n"
        "  allocation: %p, size %zu bytes\n",
        where, rec->user_ptr, rec->user_size);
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
                "heapguard: USE AFTER FREE detected: write to freed block %p, size %zu bytes\n",
                rec->user_ptr, rec->user_size);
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

static void report_leaks(void) {
    size_t leak_count = 0;
    size_t leak_bytes = 0;

    for (size_t i = 0; i < NUM_BUCKETS; i++) {
        alloc_record *rec = buckets[i];
        while (rec != NULL) {
            if (!rec->freed && !rec->internal) {
                fprintf(stderr, "heapguard: LEAK: %p, size %zu bytes\n",
                    rec->user_ptr, rec->user_size);
                leak_count++;
                leak_bytes += rec->user_size;
            }
            rec = rec->next;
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
    tracking_enabled = 1;
    atexit(report_leaks);
}

void *malloc(size_t size) {
    init_real_functions();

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

    size_t user_size = nmemb * size;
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

    alloc_record *rec = table_lookup(ptr);
    if (rec == NULL) {
        /* not one of ours - pass straight through */
        real_free(ptr);
        return;
    }

    if (rec->freed) {
        fprintf(stderr,
            "heapguard: DOUBLE FREE detected: %p\n", ptr);
        fflush(stderr);
        return;
    }

    check_redzones(rec, "free");
    rec->freed = 1;
    memset(rec->user_ptr, POISON_BYTE, rec->user_size);
    quarantine_push(rec);
}
