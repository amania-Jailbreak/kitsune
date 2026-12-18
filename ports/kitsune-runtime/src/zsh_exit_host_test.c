/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Host-only sequence probe; each scenario is an independent host invocation. */
#include <assert.h>
#include <setjmp.h>
#define exit runtime_exit
#define _Exit runtime_immediate
#define _exit captured_exit
#define atexit runtime_atexit
#define fflush captured_flush
#include "zsh_exit.c"
#undef exit
#undef _Exit
#undef _exit
#undef atexit
#undef fflush

static jmp_buf done;
static int events[8], n, result, error;
static void add(int what) { assert(n < 8); events[n++] = what; }
int *__error(void) { return &error; }
int captured_flush(Stream *s) { assert(!s); add(9); return -1; }
_Noreturn void captured_exit(int status) { result = status; longjmp(done, 1); }
static void old(void) { add(1); }
static void extra(void) { add(3); }
static void newest(void) { add(2); assert(runtime_atexit(extra)==0); }
static void recursive(void) { add(4); runtime_exit(88); }
int main(int argc, char **argv) {
    int mode = argc == 2 ? argv[1][0] : 0;
    assert(runtime_atexit(0)==-1 && error==22);
    if (mode == 'c') {
        for (unsigned i=0; i<64; i++) assert(runtime_atexit(old)==0);
        assert(runtime_atexit(old)==-1 && error==12);
        return 0;
    }
    assert(runtime_atexit(old)==0);
    assert(runtime_atexit(mode=='r' ? recursive : newest)==0);
    if (!setjmp(done)) {
        if (mode == 'i') runtime_immediate(42);
        runtime_exit(23);
    }
    if (mode == 'i') assert(result==42 && n==0);
    else if (mode == 'r') assert(result==88 && n==1 && events[0]==4);
    else assert(result==23 && n==4 && events[0]==2 && events[1]==3 && events[2]==1 && events[3]==9);
    return 0;
}
