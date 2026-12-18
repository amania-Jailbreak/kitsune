// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long Size;
extern int faccessat(int,const char *,int,int);
extern int open(const char *, int, ...);
extern int close(int);
extern int *__error(void);
extern long write(int,const void *,Size);
extern void _exit(int);
#define REF(name) static __typeof__(&name) volatile run_##name=name
REF(faccessat); REF(open); REF(close); REF(__error); REF(write); REF(_exit);
#define CHECK(expr,code) do { if (!(expr)) { run__exit(code); __builtin_unreachable(); } } while (0)
__attribute__((noreturn)) void entry(void) __asm__("_main");
__attribute__((noreturn)) void entry(void) {
    const int dir=run_open("/bin",0);
    const int file=run_open("/private/etc/passwd",0);
    CHECK(dir>=0 && file>=0,41);
    CHECK(!run_faccessat(dir,"bash",5,0x10),42);
    CHECK(!run_faccessat(-1,"/bin/bash",0,0),43);
    CHECK(run_faccessat(dir,"no-such",0,0)==-1 && *run___error()==2,44);
    CHECK(run_faccessat(-1,"bash",0,0)==-1 && *run___error()==9,45);
    CHECK(run_faccessat(file,"bash",0,0)==-1 && *run___error()==20,46);
    CHECK(run_faccessat(-2,"/private/etc/passwd",1,0)==-1 && *run___error()==13,47);
    CHECK(run_faccessat(-2,"/private/etc/passwd",2,0)==-1 && *run___error()==30,48);
    CHECK(run_faccessat(dir,"bash",8,0)==-1 && *run___error()==22,49);
    CHECK(!run_faccessat(-2,"/var",0,0x20),50);
    CHECK(!run_close(file) && !run_close(dir),51);
    static const char out[]="kitsune faccessat: descriptor, real permissions, flags PASS\n";
    CHECK(run_write(1,out,sizeof(out)-1)==sizeof(out)-1,52);
    run__exit(0); __builtin_unreachable();
}
