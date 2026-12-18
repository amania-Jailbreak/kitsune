/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Read the guest's public /etc/passwd, not the protected password database.
 * Darwin LP64 field layout: Apple getpwnam(3), public declaration only. */
typedef unsigned int id32;
typedef unsigned long usize;

struct passwd {
    char *name, *public_password;
    id32 uid, gid;
    long change;
    char *classification, *gecos, *home, *shell;
    long expire;
    int fields;
};

#define OFFSET(F,N) _Static_assert(__builtin_offsetof(struct passwd,F)==(N), "passwd ABI " #F)
OFFSET(uid,16); OFFSET(gid,20); OFFSET(change,24); OFFSET(classification,32);
OFFSET(gecos,40); OFFSET(home,48); OFFSET(shell,56); OFFSET(expire,64); OFFSET(fields,72);
_Static_assert(sizeof(struct passwd)==80 && _Alignof(struct passwd)==8, "passwd LP64");

extern int open(const char *, int, ...);
extern long read(int, void *, usize);
extern int close(int);
extern int *__error(void);

struct cursor { int fd; usize start, end; char data[256]; };
static struct cursor enumeration = {.fd=-1};
enum { NOT_STARTED, OPEN, ENDED, ERROR };
static int enum_state, enum_error;
static char line[1024], empty[]="";
static struct passwd result;

static int fetch_byte(struct cursor *file) {
    while (file->start == file->end) {
        long n = read(file->fd, file->data, sizeof(file->data));
        if (n < 0) {
            if (*__error()==4) continue; /* EINTR */
            return -2;
        }
        if (!n) return -1;
        file->start=0;
        file->end=(usize)n;
    }
    return (unsigned char)file->data[file->start++];
}

static int decimal(const char *p, id32 *out) {
    id32 n=0;
    if (!*p) return 0;
    for (; *p; ++p) {
        if (*p<'0' || *p>'9') return 0;
        id32 digit=(id32)(*p-'0');
        if (n>(0xffffffffu-digit)/10) return 0;
        n=n*10+digit;
    }
    *out=n;
    return 1;
}

static int parse(usize n) {
    if (!n || line[0]=='#') return 0;
    char *p[7]={line};
    unsigned parts=1;
    for (usize i=0;i<n;++i) {
        if (line[i]!=':') continue;
        if (parts==7) return 0;
        line[i]=0;
        p[parts++]=line+i+1;
    }
    id32 uid,gid;
    if (parts!=7 || !*p[0] || !decimal(p[2],&uid) || !decimal(p[3],&gid))
        return 0;
    result=(struct passwd){
        .name=p[0], .public_password=p[1], .uid=uid, .gid=gid,
        .classification=empty, .gecos=p[4], .home=p[5], .shell=p[6]
    };
    return 1;
}

/* 1 is a valid record, 0 is clean EOF, -1 is I/O error. Overlong,
 * embedded-NUL or malformed records are discarded through the newline. */
static int next(struct cursor *file) {
    for (;;) {
        usize n=0;
        int invalid=0, c;
        while ((c=fetch_byte(file))>=0 && c!='\n') {
            if (!c || n==sizeof(line)-1) invalid=1;
            else line[n++]=(char)c;
        }
        if (c==-2) return -1;
        if (n && line[n-1]=='\r') --n;
        line[n]=0;
        if (!invalid && parse(n)) return 1;
        if (c==-1) return 0;
    }
}

static int same(const char *a,const char *b) {
    while (*a && *a==*b) {++a; ++b;}
    return *a==*b;
}

static struct passwd *lookup(const char *name, id32 uid) {
    const int saved=*__error();
    char query[sizeof(line)];
    if (name) {
        usize n=0;
        while (n<sizeof(query) && name[n]) { query[n]=name[n]; ++n; }
        if (n==sizeof(query)) { *__error()=63; return 0; }
        query[n]=0;
        name=query;
    }
    struct cursor file;
    file.fd=open("/etc/passwd",0);
    if (file.fd<0) return 0;
    file.start=file.end=0;
    int rc;
    while ((rc=next(&file))>0) {
        if (name ? same(name,result.name) : result.uid==uid) break;
    }
    const int failed=*__error();
    if (close(file.fd)<0 && rc>=0) return 0;
    *__error()=rc<0 ? failed : saved;
    return rc>0 ? &result : 0;
}

struct passwd *getpwuid(id32 uid) {return lookup(0,uid);}
struct passwd *getpwnam(const char *name) {
    if (!name) { *__error()=22; return 0; }
    return lookup(name,0);
}

void endpwent(void) {
    int fd=enumeration.fd;
    enumeration.fd=-1;
    enum_state=NOT_STARTED;
    if (fd>=0) (void)close(fd);
}

static int begin(void) {
    enumeration.fd=open("/etc/passwd",0);
    enumeration.start=enumeration.end=0;
    if (enumeration.fd>=0) { enum_state=OPEN; return 1; }
    enum_error=*__error();
    enum_state=ERROR;
    return 0;
}

void setpwent(void) {
    endpwent();
    (void)begin();
}

struct passwd *getpwent(void) {
    const int saved=*__error();
    if (enum_state==NOT_STARTED && !begin()) return 0;
    if (enum_state==ERROR) { *__error()=enum_error; return 0; }
    if (enum_state==ENDED) return 0;
    int rc=next(&enumeration);
    if (rc>0) { *__error()=saved; return &result; }
    int failed=*__error();
    const int close_result=close(enumeration.fd);
    enumeration.fd=-1;
    if (rc<0 || close_result<0) {
        enum_error=rc<0 ? failed : *__error();
        enum_state=ERROR;
        *__error()=enum_error;
    } else {
        enum_state=ENDED;
        *__error()=saved;
    }
    return 0;
}
