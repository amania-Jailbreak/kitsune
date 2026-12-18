// SPDX-License-Identifier: MIT OR Apache-2.0
#include "abi.h"
typedef unsigned long Size;
typedef long Count;
extern int open(const char *, int, ...);
extern Count read(int, void *, Size);
extern Count write(int, const void *, Size);
extern int close(int);
extern int *__error(void);
extern int kitsune_errno_attach(int *);
extern void _exit(int);
extern Size rt_clock(void);
extern Size rt_thread_id(void);
extern int rt_timebase(unsigned [2]);
extern int rt_wait_until(Size);
extern int rt_make_thread(void (*)(void *), void *, void *);
extern __attribute__((noreturn)) void rt_end_thread(void);

// Eager Mach-O import slots exercise the actual shared library.
static int (*volatile op)(const char *, int, ...) = open;
static Count (*volatile rd)(int, void *, Size) = read;
static Count (*volatile wr)(int, const void *, Size) = write;
static int (*volatile cl)(int) = close;
static int *(*volatile er)(void) = __error;
static int (*volatile attach)(int *) = kitsune_errno_attach;
static void (*volatile finish)(int) = _exit;

static int parent_errno=301, child_errno=302, spare=303;
static unsigned ratio[2];
static Size parent_thread_id;
static unsigned phase;
static _Alignas(16) unsigned char child_stack[16384];

static const char marker[] = "kitsune libc: thread errno isolation PASS\n";
static const char fixture[] = "/usr/share/kitsune-runtime/fixture";
static const char missing[] = "/usr/share/kitsune-runtime/not-placed";

__attribute__((noreturn)) static void quit(int status) {
    finish(status);
    for (;;) {}
}

static void delay(Size ns) {
    Size ticks = (ns * ratio[1] + ratio[0] - 1) / ratio[0];
    if (!ticks || rt_wait_until(rt_clock()+ticks) != 0) quit(30);
}
static void set_phase(unsigned n) {
    __asm__ volatile ("stlr %w0, [%1]" :: "r"(n), "r"(&phase) : "memory");
}
static unsigned get_phase(void) {
    unsigned n;
    __asm__ volatile ("ldar %w0, [%1]" : "=r"(n) : "r"(&phase) : "memory");
    return n;
}

static void child(void *cell) {
    if (!rt_thread_id() || rt_thread_id()==parent_thread_id) quit(51);
    if (er()!=0 || cell!=&child_errno) quit(31);
    if (attach(cell)!=0 || er()!=&child_errno || *er()!=0) quit(32);
    if (cl(-1)!=-1 || *er()!=RT_EBADF) quit(33);
    set_phase(1);
    delay(120000000);
    if (er()!=&child_errno || *er()!=RT_EBADF) quit(34);
    int fd=op(fixture,RT_RDONLY);
    char bytes[12];
    if (fd<0 || rd(fd,bytes,sizeof(bytes))!=10 ||
        bytes[0]!='k' || bytes[9]!='o' || cl(fd)!=0 || *er()!=RT_EBADF)
        quit(35);
    set_phase(2);
    rt_end_thread();
}

int main(void) {
    if (er()!=0 || attach(&parent_errno)!=0 || er()!=&parent_errno || *er()!=0) quit(40);
    if (op(missing,RT_RDONLY)!=-1 || *er()!=RT_ENOENT || child_errno!=302) quit(41);
    if (attach(&spare)!=-1 || er()!=&parent_errno || *er()!=RT_ENOENT || spare!=303) quit(42);
    if (rt_timebase(ratio)!=0 || !ratio[0] || !ratio[1]) quit(43);
    parent_thread_id=rt_thread_id();
    if (!parent_thread_id) quit(52);
    if (rt_make_thread(child,&child_errno,child_stack+sizeof(child_stack))!=0) quit(44);
    if (rt_thread_id()!=parent_thread_id) quit(53);
    if (er()!=&parent_errno || *er()!=RT_ENOENT) quit(54);
    delay(20000000);
    if (get_phase()!=1 || er()!=&parent_errno || *er()!=RT_ENOENT) quit(45);
    *er()=123;
    delay(160000000);
    if (rt_thread_id()!=parent_thread_id) quit(55);
    if (get_phase()!=2 || er()!=&parent_errno || *er()!=123 || child_errno!=RT_EBADF) quit(46);
    if (wr(1,marker,sizeof(marker)-1)!=sizeof(marker)-1 || *er()!=123) quit(47);
    quit(0);
}
