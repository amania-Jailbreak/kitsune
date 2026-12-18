// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __SIZE_TYPE__ Size;
extern char **environ;
extern char *getenv(const char *);
extern int setenv(const char *, const char *, int);
extern int putenv(char *);
extern int unsetenv(const char *);
extern int *__error(void);
extern long write(int,const void *,Size);
extern void _exit(int);
extern void *__stdinp, *__stdoutp, *__stderrp;
extern int fileno(void *);
extern int isatty(int);
extern int open(const char *,int,...);
extern int close(int);
extern int ioctl(int,unsigned long,...);

// Produce eager binds; this controlled bootstrap path has no lazy binder.
static char *(*volatile env_get)(const char *) = getenv;
static int (*volatile env_set)(const char *,const char *,int) = setenv;
static int (*volatile env_put)(char *) = putenv;
static int (*volatile env_unset)(const char *) = unsetenv;
static int *(*volatile error_cell)(void) = __error;
static long (*volatile send)(int,const void *,Size) = write;
static void (*volatile end)(int) = _exit;
static int (*volatile get_fd)(void *) = fileno;
static int (*volatile tty)(int) = isatty;
static int (*volatile open_file)(const char *,int,...) = open;
static int (*volatile close_file)(int) = close;
static int (*volatile device_request)(int,unsigned long,...) = ioctl;

static _Noreturn void finish(unsigned code) {
    end((int)code);
    for (;;) {}
}
static int same(const char *a,const char *b) {
    if (!a || !b) return 0;
    while (*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}
int main(int argc, char **argv, char **envp) {
    (void)argv;
    if (argc<1 || !environ || !*environ || !envp || environ==envp) finish(31);
    if (!__stdinp || !__stdoutp || !__stderrp || get_fd(__stdinp)!=0 ||
        get_fd(__stdoutp)!=1 || get_fd(__stderrp)!=2) finish(30);
    const char *base=argc==1 ? "KITSUNE" : "KITSUNE_SERVICE";
    if (!same(env_get(base),argc==1 ? "1" : "bootstrap")) finish(32);
    int *err=error_cell();
    *err=37;
    char src[]="original";
    if (env_set("TERM",src,1) || env_set("TERMX","neighbor",1)) finish(33);
    src[0]='X';
    if (!same(env_get("TERM"),"original") || !same(env_get("TERMX"),"neighbor") || *err!=37) finish(34);
    if (env_set("TERM","skip",0) || !same(env_get("TERM"),"original")) finish(35);
    char borrow[]="TERM=shared";
    if (env_put(borrow) || env_get("TERM")!=borrow+5) finish(36);
    borrow[5]='S';
    if (!same(env_get("TERM"),"Shared") || env_unset("TERM")) finish(37);
    if (env_get("TERM") || !same(env_get("TERMX"),"neighbor") || *err!=37) finish(38);
    if (env_unset("BAD=NAME")!=-1 || *error_cell()!=22) finish(39);
    if (!same(env_get(base),argc==1 ? "1" : "bootstrap")) finish(40);
    unsigned short sz[4]={0,0,0,0};
    if (!tty(0) || !tty(1) || !tty(2) || device_request(1,0x40087468UL,(void *)sz)
        || sz[0]!=24 || sz[1]!=80) finish(43);
    int fd=open_file("/usr/share/kitsune-runtime/fixture",0);
    if (fd<3 || tty(fd) || *error_cell()!=25 || close_file(fd)) finish(44);
    const char pass[]="kitsune libc: guest startup environ, stdio and tty PASS\n";
    if (send(1,pass,sizeof pass-1)!=(long)(sizeof pass-1)) finish(41);
    finish(0);
}
