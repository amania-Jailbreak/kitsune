// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long Size;
extern volatile int __mb_cur_max;
extern int ___mb_cur_max(void);
extern long write(int,const void *,Size);
extern void _exit(int);
#define REF(name) static __typeof__(&name) volatile run_##name=name
REF(___mb_cur_max); REF(write); REF(_exit);
__attribute__((noreturn)) void entry(void) __asm__("_main");
__attribute__((noreturn)) void entry(void) {
    static const char line[]="Darwin MB_CUR_MAX data and accessor both report 1\n";
    if (__mb_cur_max != 1 || run____mb_cur_max() != 1)
        run__exit(41);
    if (run_write(1,line,sizeof(line)-1) != sizeof(line)-1)
        run__exit(42);
    run__exit(0);
    __builtin_unreachable();
}
