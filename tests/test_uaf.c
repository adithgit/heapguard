#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Must exceed QUARANTINE_CAPACITY in src/guard.c so the freed block below
 * actually gets evicted from quarantine and its poison bytes checked. */
#define FILLER_FREES 20

int main(void) {
    printf("allocating 32 bytes\n");
    char *buf = malloc(32);

    printf("freeing it\n");
    free(buf);

    printf("writing to freed memory (use-after-free)\n");
    memcpy(buf, "still writing after free!!", 27);

    printf("doing %d more frees to push it out of quarantine\n", FILLER_FREES);
    for (int i = 0; i < FILLER_FREES; i++) {
        void *filler = malloc(16);
        free(filler);
    }

    printf("done\n");
    return 0;
}
