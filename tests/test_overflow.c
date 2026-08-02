#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("allocating 32 bytes\n");
    char *buf = malloc(32);

    printf("writing 33 bytes into a 32 byte buffer (1-byte overflow)\n");
    memset(buf, 'A', 33); /* deliberate off-by-one overflow */

    printf("freeing buffer (overflow should be caught here)\n");
    free(buf);

    printf("done\n");
    return 0;
}
