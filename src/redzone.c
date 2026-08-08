#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "heapguard_internal.h"

alloc_record *buckets[NUM_BUCKETS];
pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;

static alloc_record *quarantine[QUARANTINE_CAPACITY];
static size_t quarantine_next = 0;
static pthread_mutex_t quarantine_lock = PTHREAD_MUTEX_INITIALIZER;

static size_t hash_ptr(void *p) {
    return ((uintptr_t)p >> 4) % NUM_BUCKETS;
}

void table_insert(void *base_ptr, void *user_ptr, size_t user_size) {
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

alloc_record *table_lookup(void *user_ptr) {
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

void check_redzones(alloc_record *rec, const char *where) {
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

void quarantine_push(alloc_record *rec) {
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
