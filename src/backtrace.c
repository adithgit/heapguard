#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "heapguard_internal.h"

/* glibc's backtrace() can call malloc() internally (to cache unwind info on
 * first use per thread). Since our malloc() calls capture_backtrace(), an
 * unguarded call here recurses into backtrace() forever and blows the
 * stack. This flag breaks the cycle: the reentrant call just gets an empty
 * trace instead of recursing. */
__thread int capturing_backtrace = 0;

/* setenv()/unsetenv() around the popen() calls below internally call
 * malloc() too (glibc's __add_to_environ growing the environ array). Same
 * false-positive-leak problem, same fix: mark allocations made while this
 * flag is set as internal. */
__thread int adjusting_env = 0;

void capture_backtrace(backtrace_info *bt) {
    if (capturing_backtrace) {
        bt->depth = 0;
        return;
    }
    capturing_backtrace = 1;
    bt->depth = backtrace(bt->frames, MAX_BT_FRAMES);
    capturing_backtrace = 0;
}

static void strip_newline(char *s) {
    size_t len = strlen(s);
    if (len > 0 && s[len - 1] == '\n') {
        s[len - 1] = '\0';
    }
}

/* Resolves each frame to a function name + file:line via addr2line, which
 * needs the target binary compiled with -g. Frames inside libguard.so
 * itself (our own malloc/free plumbing) are skipped. This forks a
 * subprocess per frame - fine for a debugging tool, not for a hot path. */
void print_backtrace(const backtrace_info *bt) {
    /* popen() forks /bin/sh before it even runs the addr2line command, and
     * that shell inherits our full environment - including LD_PRELOAD - so
     * it loads libguard.so into itself too. Unset it around the popen
     * calls so children never inherit it in the first place. */
    char saved_preload[256] = {0};
    int had_preload = 0;
    const char *existing = getenv("LD_PRELOAD");
    if (existing != NULL) {
        strncpy(saved_preload, existing, sizeof(saved_preload) - 1);
        had_preload = 1;
        adjusting_env = 1;
        unsetenv("LD_PRELOAD");
        adjusting_env = 0;
    }

    for (int i = 0; i < bt->depth; i++) {
        void *addr = bt->frames[i];
        Dl_info info;

        if (!dladdr(addr, &info) || info.dli_fname == NULL) {
            fprintf(stderr, "    [%p]\n", addr);
            continue;
        }
        if (strstr(info.dli_fname, "libguard.so") != NULL) {
            continue;
        }

        uintptr_t offset = (uintptr_t)addr - (uintptr_t)info.dli_fbase;
        char cmd[600];
        /* LD_PRELOAD= clears it for this one subprocess - otherwise
         * addr2line itself inherits our malloc/free interposition and
         * crashes, since it's not a program we're meant to be wrapping. */
        snprintf(cmd, sizeof(cmd), "LD_PRELOAD= addr2line -f -C -e \"%s\" 0x%lx 2>/dev/null",
            info.dli_fname, (unsigned long)offset);

        char func[256] = "??";
        char loc[256] = "??";
        FILE *fp = popen(cmd, "r");
        if (fp != NULL) {
            if (fgets(func, sizeof(func), fp) != NULL) strip_newline(func);
            if (fgets(loc, sizeof(loc), fp) != NULL) strip_newline(loc);
            pclose(fp);
        }
        fprintf(stderr, "    at %s (%s) [%p]\n", func, loc, addr);
    }

    if (had_preload) {
        adjusting_env = 1;
        setenv("LD_PRELOAD", saved_preload, 1);
        adjusting_env = 0;
    }
}
