CC = gcc
CFLAGS = -Wall -Wextra -g -O0 -fPIC -std=c11 -Iinclude
LDFLAGS = -shared -ldl -lpthread
TESTFLAGS = -Wall -Wextra -g -O0 -std=c11 -rdynamic

SRCS = src/init.c src/backtrace.c src/redzone.c src/strict.c src/leak.c src/interpose.c

all: libguard.so tests

libguard.so: $(SRCS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

tests: tests/test_overflow tests/test_leak tests/test_uaf tests/test_strict_overflow

tests/test_overflow: tests/test_overflow.c
	$(CC) $(TESTFLAGS) -o $@ $^

tests/test_leak: tests/test_leak.c
	$(CC) $(TESTFLAGS) -o $@ $^

tests/test_uaf: tests/test_uaf.c
	$(CC) $(TESTFLAGS) -o $@ $^

tests/test_strict_overflow: tests/test_strict_overflow.c
	$(CC) $(TESTFLAGS) -o $@ $^

clean:
	rm -f libguard.so tests/test_overflow tests/test_leak tests/test_uaf tests/test_strict_overflow

.PHONY: all clean tests
