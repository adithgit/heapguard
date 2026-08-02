#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("allocating 64 bytes and never freeing it\n");
    void *leaked = malloc(64);
    (void)leaked;

    printf("exiting without freeing\n");
    return 0;
}
