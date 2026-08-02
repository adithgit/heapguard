CC = gcc
CFLAGS = -Wall -Wextra -g -O0 -fPIC -std=c11
LDFLAGS = -shared -ldl -lpthread

all: libguard.so tests

libguard.so: src/guard.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

tests: tests/test_overflow tests/test_leak tests/test_uaf

tests/test_overflow: tests/test_overflow.c
	$(CC) -Wall -Wextra -g -O0 -std=c11 -o $@ $^

tests/test_leak: tests/test_leak.c
	$(CC) -Wall -Wextra -g -O0 -std=c11 -o $@ $^

tests/test_uaf: tests/test_uaf.c
	$(CC) -Wall -Wextra -g -O0 -std=c11 -o $@ $^

clean:
	rm -f libguard.so tests/test_overflow tests/test_leak tests/test_uaf

.PHONY: all clean tests
