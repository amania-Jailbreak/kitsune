/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original narrow id/whoami/groups/printenv programs for the guest. */
typedef unsigned long Size;
typedef unsigned Id;
struct Passwd {
    char *name,*password; Id uid,gid; long changed;
    char *classification,*gecos,*home,*shell; long expires; int fields;
};
struct Group { char *name,*password; Id gid; char **members; };
extern Id getuid(void), geteuid(void), getgid(void), getegid(void);
extern struct Passwd *getpwuid(Id);
extern struct Group *getgrgid(Id);
extern char *getenv(const char *);
extern char **environ;
extern long write(int,const void *,Size);
extern int *__error(void);
extern _Noreturn void _exit(int);
#define REF(n) static __typeof__(&n) volatile via_##n=n
REF(getuid); REF(geteuid); REF(getgid); REF(getegid); REF(getpwuid); REF(getgrgid);
REF(getenv); REF(write); REF(__error); REF(_exit);
#undef REF
static char ***volatile environment = &environ;
enum { ID=1, WHOAMI=2, GROUPS=3, PRINTENV=4 };
#ifndef KITSUNE_TOOL
#error build with one KITSUNE_TOOL value
#endif

static int emit(int fd,const char *p,Size n) {
    while (n) {
        long got=via_write(fd,p,n);
        if (got<0&&*via___error()==4) continue;
        if (got<=0||(Size)got>n) return -1;
        p+=got;
        n-=(Size)got;
    }
    return 0;
}
static int text(int fd,const char *p) {
    Size n=0;
    while (p[n]) ++n;
    return emit(fd,p,n);
}
static int equal(const char *a,const char *b) {
    while (*a&&*a==*b) {++a;++b;}
    return *a==*b;
}
static int number(Id id) {
    char buf[10];
    Size i=sizeof(buf);
    do { buf[--i]=(char)('0'+id%10); id/=10; } while (id);
    return emit(1,buf+i,sizeof(buf)-i);
}
static const char *name(Id id,int group) {
    if (group) {
        struct Group *entry=via_getgrgid(id);
        return entry?entry->name:0;
    }
    struct Passwd *entry=via_getpwuid(id);
    return entry?entry->name:0;
}
static int value(Id id,int group,int symbolic) {
    const char *label=symbolic?name(id,group):0;
    return label?text(1,label):number(id);
}
static int named_number(Id id,int group) {
    if (number(id)<0) return -1;
    const char *label=name(id,group);
    return label&&(text(1,"(")<0||text(1,label)<0||text(1,")")<0)?-1:0;
}
static int fields(const char *field,Id id,int group) {
    return text(1,field)<0||named_number(id,group)<0?-1:0;
}
/* The kernel's credential API currently has real/effective primary GIDs.
 * A textual group database's membership list is not process authorization. */
static int group_list(Id rg,Id eg,int labeled,int symbolic) {
    int (*print)(Id,int)=named_number;
    if (labeled) {
        if (print(eg,1)<0 || (rg!=eg&&(text(1,",")<0||print(rg,1)<0))) return -1;
    } else {
        if (value(eg,1,symbolic)<0
            || (rg!=eg&&(text(1," ")<0||value(rg,1,symbolic)<0))) return -1;
    }
    return text(1,"\n");
}
static int id(int argc,char **argv) {
    unsigned select=0, symbolic=0, real=0;
    for (int i=1;i<argc;++i) {
        const char *arg=argv[i];
        if (equal(arg,"--")&&i+1==argc) break;
        if (*arg++!='-'||!*arg) goto usage;
        for (;*arg;++arg) {
            if (*arg=='n') symbolic=1;
            else if (*arg=='r') real=1;
            else if (*arg=='u'||*arg=='g'||*arg=='G') {
                if (select&&select!=(unsigned)*arg) goto usage;
                select=(unsigned)*arg;
            } else goto usage;
        }
    }
    if ((!select&&(symbolic||real))||(select=='G'&&real)) goto usage;
    const Id ru=via_getuid(), eu=via_geteuid(), rg=via_getgid(), eg=via_getegid();
    if (select=='u'||select=='g') {
        const int group=select=='g';
        return value(group?(real?rg:eg):(real?ru:eu),group,symbolic)<0||text(1,"\n")<0;
    }
    if (select=='G') return group_list(rg,eg,0,symbolic)<0;
    if (fields("uid=",ru,0)<0 || fields(" gid=",rg,1)<0
        || (ru!=eu&&fields(" euid=",eu,0)<0)
        || (rg!=eg&&fields(" egid=",eg,1)<0)
        || text(1," groups=")<0) return 1;
    return group_list(rg,eg,1,0)<0;
usage:
    (void)text(2,"usage: id [-u|-g|-G] [-n] [-r]\n");
    return 2;
}
static int whoami(int argc) {
    if (argc!=1) { (void)text(2,"usage: whoami\n"); return 2; }
    const char *label=name(via_geteuid(),0);
    if (!label) {
        (void)text(2,"whoami: no guest name for effective user ID\n");
        return 1;
    }
    return text(1,label)<0||text(1,"\n")<0;
}
static int groups(int argc) {
    if (argc!=1) { (void)text(2,"usage: groups\n"); return 2; }
    return group_list(via_getgid(),via_getegid(),0,1)<0;
}
static int printenv(int argc,char **argv) {
    int at=1, zero=0, missing=0;
    while (at<argc) {
        const char *arg=argv[at];
        if (equal(arg,"--")) { ++at; break; }
        if (equal(arg,"-0")) { zero=1; ++at; continue; }
        if (arg[0]=='-') { (void)text(2,"usage: printenv [-0] [name ...]\n"); return 2; }
        break;
    }
    char delim=zero?'\0':'\n';
    if (at==argc) {
        char **env=*environment;
        if (!env) return 1;
        for (;*env;++env) if (text(1,*env)<0||emit(1,&delim,1)<0) return 1;
        return 0;
    }
    for (;at<argc;++at) {
        const char *result=via_getenv(argv[at]);
        if (!result) missing=1;
        else if (text(1,result)<0||emit(1,&delim,1)<0) return 1;
    }
    return missing;
}
int main(int argc,char **argv) {
    int rc=2;
    switch (KITSUNE_TOOL) {
        case ID: rc=id(argc,argv);break;
        case WHOAMI: rc=whoami(argc);break;
        case GROUPS: rc=groups(argc);break;
        case PRINTENV: rc=printenv(argc,argv);break;
    }
    via__exit(rc);
    for (;;) {}
}
