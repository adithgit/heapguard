# heapguard

A small `LD_PRELOAD`-based heap memory error detector for C programs on Linux.
Wraps `malloc`/`free`/`calloc`/`realloc` to catch buffer overflows,
use-after-free, double-free, and leaks without recompiling the target
program.

Status: Week 1 in progress — redzone-based overflow detection working.

## Usage

```bash
make
LD_PRELOAD=./libguard.so ./your_program
```

## Development

Requires Linux/glibc semantics (`LD_PRELOAD`, `dlsym(RTLD_NEXT, ...)`), so
development happens in Docker even on a macOS host:

```bash
docker build -t heapguard-dev -f docker/Dockerfile .
docker run --rm -it -v "$(pwd)":/work heapguard-dev bash
```

Inside the container:

```bash
make
LD_PRELOAD=./libguard.so ./tests/test_overflow
```
