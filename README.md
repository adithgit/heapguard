# heapguard

An `LD_PRELOAD`-based heap memory error detector for C programs on Linux.
Wraps `malloc`/`free`/`calloc`/`realloc` to catch buffer overflows,
use-after-free, double-free, and leaks — without recompiling or modifying
the target program.

```
$ LD_PRELOAD=./libguard.so ./your_program
heapguard: HEAP BUFFER OVERFLOW detected at free
  allocation: 0xaaab1053a3a0, size 32 bytes
  allocated at:
    at main (your_program.c:7) [0xaaaae8ad0a30]
```

## Two detection modes

**Redzone mode (default).** Every allocation is padded with 16 guard bytes
on each side, filled with a sentinel value. `free()` checks the guard bytes
are intact before releasing the block, and freed memory is poisoned and
held in a quarantine ring rather than released immediately — so a
use-after-free write is caught retroactively once the block ages out of
the ring. Cheap, but detection is *lazy*: an overflow is only noticed the
next time the block is checked, not at the moment it happens.

**Strict mode** (`HEAPGUARD_MODE=strict`). Every allocation gets its own
`mmap` region with an unmapped guard page immediately after it, and the
user's data is right-aligned to butt up against that page exactly — so an
overflow of even one byte faults **immediately**, at the instruction that
caused it, via a `SIGSEGV` handler that identifies the allocation and
prints a backtrace captured at the exact fault. This is the mode that's
directly comparable to how AddressSanitizer traps overflows, at the cost
of a full page of memory per allocation.

| | Redzone mode | Strict mode |
|---|---|---|
| Overflow detected | at next `free()` | at the instruction that caused it |
| Memory overhead | 32 bytes/allocation | rounds up to a full page/allocation |
| Needs recompiling target | no | no |
| Comparable to | a lightweight Electric Fence | AddressSanitizer's redzone trap |

## What it catches

- **Heap buffer overflow** — redzone corruption (default mode) or a fault
  on the guard page (strict mode)
- **Use-after-free** — a write to freed, poisoned memory, detected when
  the block ages out of quarantine (default mode), or an immediate fault
  after strict mode's `free()` fully unmaps the region
- **Double free** — a second `free()` on an already-freed pointer
- **Memory leaks** — reported at process exit via an `atexit` handler,
  each with the allocation-site backtrace

Every report includes a call stack resolved to `function (file:line)` via
`dladdr` + `addr2line`, not just a raw pointer.

## Usage

```bash
make

# redzone mode (default)
LD_PRELOAD=./libguard.so ./your_program

# strict mode
HEAPGUARD_MODE=strict LD_PRELOAD=./libguard.so ./your_program
```

Target binaries should be compiled with `-g` (debug symbols) and
`-rdynamic` (exports symbols so `dladdr` can resolve them) for readable
backtraces. Without these, reports still work but frames fall back to raw
addresses.

## Development

This relies on Linux/glibc-specific behavior (`LD_PRELOAD`,
`dlsym(RTLD_NEXT, ...)`, `mmap`/`mprotect` semantics), so development
happens in Docker even on a macOS host — macOS's dyld doesn't support the
same interposition mechanism.

```bash
docker build -t heapguard-dev -f docker/Dockerfile .
docker run --rm -v "$(pwd)":/work heapguard-dev bash
```

Inside the container:

```bash
make
LD_PRELOAD=./libguard.so ./tests/test_overflow
LD_PRELOAD=./libguard.so ./tests/test_leak
LD_PRELOAD=./libguard.so ./tests/test_uaf
HEAPGUARD_MODE=strict LD_PRELOAD=./libguard.so ./tests/test_strict_overflow
```
