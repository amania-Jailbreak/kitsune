/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#define probe credentials_probe_unused
#include "credentials_probe.c"
#undef probe

static int error;
int *__error(void) { return &error; }
static long checked(struct result r) {
    if (r.err) { error=(int)r.out; return -1; }
    return (long)r.out;
}
int open(const char *name,int flags,...) {
    return (int)checked(c(5,(u64)name,(u64)flags,0,0,0));
}
long read(int fd, void *buf,unsigned long len) {
    return checked(c(3,(u64)fd,(u64)buf,len,0,0));
}
int close(int fd) { return (int)checked(one(6,(u64)fd)); }
struct passwd {
    char *name,*password;
    unsigned uid,gid;
    long change;
    char *classification,*gecos,*home,*shell;
    long expiry;
    int fields;
};
struct group {char *name,*password; unsigned id; char **members;};
extern struct passwd *getpwnam(const char *),*getpwuid(unsigned);
extern struct group *getgrnam(const char *),*getgrgid(unsigned),*getgrent(void);
extern void setgrent(void),endgrent(void);
static int eq(const char *a,const char *b) {
    while (*a&&*a==*b) {++a;++b;}
    return *a==*b;
}
static void database(unsigned uid,unsigned gid) {
    struct passwd *p=getpwnam("developer");
    CHECK(p&&p->uid==uid&&p->gid==gid&&eq(p->shell,"/bin/accounts"),51);
    CHECK(getpwuid(uid)&&eq(getpwuid(uid)->name,"developer"),52);
    error=26;
    CHECK(!getpwnam("malformed") && !getpwuid(77) && error==26,53);
    struct group *g=getgrgid(gid);
    CHECK(g&&eq(g->name,"staff")&&eq(g->members[0],"developer")
          &&eq(g->members[1],"operator")&&!g->members[2],54);
    CHECK(getgrnam("staff")&&getgrnam("staff")->id==gid,55);
    CHECK(!getgrnam("malformed")&&!getgrnam("overflow")&&!getgrnam("nul")
          &&!getgrnam("long")&&!getgrgid(888)&&error==26,56);
    setgrent();
    CHECK((g=getgrent())&&eq(g->name,"wheel")&&!g->members[0],57);
    CHECK((g=getgrent())&&eq(g->name,"staff")&&g->id==gid,58);
    CHECK((g=getgrent())&&eq(g->name,"operators")&&g->id==77,59);
    CHECK((g=getgrent())&&eq(g->name,"last"),60);
    CHECK(!getgrent()&&!getgrent()&&error==26,61);
    endgrent();
}
_Noreturn void probe(unsigned long argc,const char **argv) {
    (void)argv;
    database(501,20);
    if (argc>1) {
        CHECK(ok(one(24,0),501)&&ok(one(25,0),501)
              &&ok(one(47,0),20)&&ok(one(43,0),20)&&denied(one(23,0),1),62);
        text("kitsune accounts: selected uid/gid inherited through exec PASS\n");
        done(0);
    }
    text("kitsune accounts: guest passwd/group and parser controls PASS\n");
    struct passwd *entry=getpwnam("developer");
    CHECK(entry,63);
    unsigned uid=entry->uid,gid=entry->gid;
    CHECK(ok(one(181,gid),0)&&ok(one(23,uid),0),64);
    struct result child=one(2,0);
    CHECK(!child.err,65);
    if (child.second) {
        char *args[]={"/bin/accounts","after-exec",0};
        char *env[]={0};
        c(59,(u64)args[0],(u64)args,(u64)env,0,0);
        done(66);
    }
    unsigned wait=99;
    CHECK(ok(c(7,child.out,(u64)&wait,0,0,0),child.out)&&!wait,67);
    done(0);
}
