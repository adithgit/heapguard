#include <stdio.h>

#include "heapguard_internal.h"

void report_leaks(void) {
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
