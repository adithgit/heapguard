#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void trigger_overflow(char *buf) {
    /* one byte past the end - in strict mode this lands on the guard page
     * and should fault immediately, right here, not later at free() */
    buf[32] = 'X';
}

int main(void) {
    printf("allocating 32 bytes (strict mode)\n");
    char *buf = malloc(32);
    memset(buf, 'A', 32);

    printf("about to write 1 byte past the end\n");
    trigger_overflow(buf);

    printf("if you see this, the overflow was not caught\n");
    free(buf);
    return 0;
}
