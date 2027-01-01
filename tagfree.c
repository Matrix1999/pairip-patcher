/*
 * PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
 * Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
 * or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
 * and Identity Crisis material apply to that upstream material and are
 * reproduced in NOTICE and THIRD_PARTY_NOTICES.md.
 */

#define _GNU_SOURCE
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <fcntl.h>

/* reseam clears PR_TAGGED_ADDR_ENABLE via prctl(PR_SET_TAGGED_ADDR_CTRL, 0),
   which makes the kernel reject tagged heap pointers in syscall arguments
   (open/dlopen/pread/write -> EFAULT) on every thread. Keep the bit set. */
static int (*real_prctl)(int, ...) = NULL;
int prctl(int option, ...) {
    if (!real_prctl) real_prctl = (int(*)(int,...))dlvsym(RTLD_NEXT, "prctl", "LIBC");
    unsigned long a2=0,a3=0,a4=0,a5=0;
    va_list ap; va_start(ap, option);
    a2 = va_arg(ap, unsigned long); a3 = va_arg(ap, unsigned long);
    a4 = va_arg(ap, unsigned long); a5 = va_arg(ap, unsigned long);
    va_end(ap);
    if (option == PR_SET_TAGGED_ADDR_CTRL) a2 |= 1UL;
    return real_prctl(option, a2, a3, a4, a5);
}

/* bionic jemalloc tags every heap pointer with 0xb4 in the top byte and aborts
   if free()/realloc() sees a truncated tag. Some libjvm code path stores a
   pointer untagged; restore the constant heap tag before handing it back. */
#define HEAP_TAG 0xb400000000000000ULL
static inline void *fix_tag(void *p) {
    uintptr_t u = (uintptr_t)p;
    if (u && ((u >> 56) == 0)) u |= HEAP_TAG;
    return (void*)u;
}
static int logfd = -1;
static void rlog1(const char *s, int n) { if (logfd>=0) { ssize_t r = syscall(SYS_write, logfd, s, n); (void)r; } }
__attribute__((constructor)) static void init(void) {
    const char *path = getenv("TAGFREE_LOG");
    if (!path || !*path) path = "/data/user/0/ai.antigem/files/usr/tmp/tagfree.log";
    logfd = open(path, O_WRONLY|O_CREAT|O_APPEND, 0644);
    rlog1("[tagfree] loaded\n", 17);
}

void free(void *p) {
    static void (*real_fn)(void*) = NULL;
    if (!real_fn) real_fn = (void(*)(void*))dlvsym(RTLD_NEXT, "free", "LIBC");
    if (p && (((uintptr_t)p >> 56) == 0)) rlog1("[tagfree] restored tag on free\n", 30);
    real_fn(fix_tag(p));
}
void *realloc(void *p, size_t sz) {
    static void *(*real_fn)(void*, size_t) = NULL;
    if (!real_fn) real_fn = (void*(*)(void*,size_t))dlvsym(RTLD_NEXT, "realloc", "LIBC");
    if (p && (((uintptr_t)p >> 56) == 0)) rlog1("[tagfree] restored tag on realloc\n", 33);
    return real_fn(fix_tag(p), sz);
}
size_t malloc_usable_size(const void *p) {
    static size_t (*real_fn)(const void*) = NULL;
    if (!real_fn) real_fn = (size_t(*)(const void*))dlvsym(RTLD_NEXT, "malloc_usable_size", "LIBC");
    return real_fn(fix_tag((void*)p));
}
