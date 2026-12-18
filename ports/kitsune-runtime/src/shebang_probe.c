// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long Size;
extern int execve(const char *,char *const *,char *const *);
extern int open(const char *,int,...);
extern int fcntl(int,int,...);
extern int *__error(void);
extern long write(int,const void *,Size);
extern void _exit(int);
#define REF(name) static __typeof__(&name) volatile run_##name=name
REF(execve);REF(open);REF(fcntl);REF(__error);REF(write);REF(_exit);
#define CHECK(test,code) do { if (!(test)) { run__exit(code); __builtin_unreachable(); } } while (0)
__attribute__((noreturn)) void entry(void) __asm__("_main");
__attribute__((noreturn)) void entry(void) {
    char *const av[]={"discarded argv0","first","second",0};
    char *const ev[]={"SHEBANG_KEEP=real","LC_ALL=C",0};
    const int fd=run_open("/bin",0x01000000);
    CHECK(fd>=0 && run_fcntl(fd,1)==1,40);
    struct Case { const char* path; int error; };
    static const struct Case cases[]={
        {"/verify/relative",8},{"/verify/two-options",8},{"/verify/no-newline",8},
        {"/verify/recursive",62},{"/verify/not-executable",13},{"/verify/no-exec-interpreter",13},
        {"/verify/absent-interpreter",2},{"/verify/horizontal-overflow",8},
    };
    for (unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
        CHECK(run_execve(cases[i].path,av,ev)==-1 && *run___error()==cases[i].error,41+i);
        CHECK(run_fcntl(fd,1)==1,49);
    }
    char *args[49];
    for (int i=0;i<48;++i) args[i]="x";
    args[48]=0;
    CHECK(run_execve("/verify/shebang-ok",args,ev)==-1 && *run___error()==7 && run_fcntl(fd,1)==1,50);
    static const char trace[]="KITSUNE_SHEBANG_NEGATIVES_OK\n";
    CHECK(run_write(1,trace,sizeof(trace)-1)==sizeof(trace)-1,52);
    run_execve("/verify/shebang-ok",av,ev);
    run__exit(53);__builtin_unreachable();
}
