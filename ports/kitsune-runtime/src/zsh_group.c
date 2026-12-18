/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Scoped public /etc/group backend; no external directory service or mutable
 * accounts. Returned pointers are overwritten by the next group API call. */
typedef unsigned int id32;
typedef unsigned long usize;
struct group { char *gr_name, *gr_passwd; id32 gr_gid; char **gr_mem; };
_Static_assert(__builtin_offsetof(struct group,gr_mem)==24 && sizeof(struct group)==32,
               "Darwin LP64 group ABI");

extern int open(const char *,int,...), close(int), *__error(void);
extern long read(int,void *,usize);
struct cursor { int fd; usize next, end; unsigned char block[256]; };
static struct cursor enumeration={.fd=-1};
enum { INITIAL, OPEN, EOF_SEEN, FAILED };
static int state, last_error;
static char line[1024];
static char *members[129];
static struct group answer;

static int equal(const char *a,const char *b) {
    while (*a && *a==*b) {++a; ++b;}
    return *a==*b;
}
static int decimal(const char *p,id32 *out) {
    id32 n=0;
    if (!*p) return 0;
    for (; *p; ++p) {
        if (*p<'0' || *p>'9') return 0;
        unsigned digit=(unsigned)(*p-'0');
        if (n>(0xffffffffu-digit)/10) return 0;
        n=10*n+digit;
    }
    *out=n;
    return 1;
}
static int name_valid(const char *s) {
    if (!*s) return 0;
    for (; *s; ++s) {
        unsigned c=(unsigned char)*s;
        if (c<=32 || c>=127 || c==',' || c==':' || c=='#') return 0;
    }
    return 1;
}
static int parse(void) {
    if (!line[0] || line[0]=='#') return 0;
    char *part[4]={line};
    unsigned fields=1;
    for (char *p=line; *p; ++p) {
        if (*p!=':') continue;
        if (fields==4) return 0;
        *p=0;
        part[fields++]=p+1;
    }
    id32 id;
    if (fields!=4 || !name_valid(part[0]) || !decimal(part[2],&id)) return 0;
    unsigned n=0;
    char *start=part[3];
    if (*start) {
        for (;;) {
            char *p=start;
            while (*p && *p!=',') ++p;
            int last=!*p;
            *p=0;
            if (n==128 || !name_valid(start)) return 0;
            members[n++]=start;
            if (last) break;
            start=p+1;
        }
    }
    members[n]=0;
    answer=(struct group){part[0],part[1],id,members};
    return 1;
}
static int byte(struct cursor *f) {
    while (f->next==f->end) {
        long n=read(f->fd,f->block,sizeof(f->block));
        if (n<0) {
            if (*__error()==4) continue; /* EINTR */
            return -2;
        }
        if (!n) return -1;
        f->next=0;
        f->end=(usize)n;
    }
    return f->block[f->next++];
}
static int next(struct cursor *f) {
    for (;;) {
        usize n=0;
        int rejected=0,c;
        while ((c=byte(f))>=0 && c!='\n') {
            if (!c || n==sizeof(line)-1) rejected=1;
            else line[n++]=(char)c;
        }
        if (c==-2) return -1;
        if (n && line[n-1]=='\r') --n;
        line[n]=0;
        if (!rejected && parse()) return 1;
        if (c==-1) return 0;
    }
}
static int start(struct cursor *f) {
    f->fd=open("/etc/group",0);
    f->next=f->end=0;
    return f->fd>=0;
}
static struct group *lookup(const char *name,id32 id) {
    int entry_error=*__error();
    char key[sizeof(line)];
    if (name) {
        usize n=0;
        while (n<sizeof(key) && name[n]) { key[n]=name[n]; ++n; }
        if (n==sizeof(key)) { *__error()=63; return 0; }
        key[n]=0;
        name=key;
    }
    struct cursor f;
    if (!start(&f)) return 0;
    int rc;
    while ((rc=next(&f))>0) {
        if (name?equal(name,answer.gr_name):id==answer.gr_gid) break;
    }
    int saved=*__error();
    if (close(f.fd)<0 && rc>=0) return 0;
    *__error()=rc<0?saved:entry_error;
    return rc>0?&answer:0;
}
struct group *getgrgid(id32 id) { return lookup(0,id); }
struct group *getgrnam(const char *p) {
    if (!p) { *__error()=22; return 0; }
    return lookup(p,0);
}
void endgrent(void) {
    int fd=enumeration.fd;
    enumeration.fd=-1;
    state=INITIAL;
    if (fd>=0) (void)close(fd);
}
void setgrent(void) {
    endgrent();
    if (start(&enumeration)) state=OPEN;
    else { state=FAILED; last_error=*__error(); }
}
struct group *getgrent(void) {
    const int entry_error=*__error();
    if (state==INITIAL) setgrent();
    if (state==FAILED) { *__error()=last_error; return 0; }
    if (state==EOF_SEEN) return 0;
    int rc=next(&enumeration);
    if (rc>0) { *__error()=entry_error; return &answer; }
    int read_error=*__error(), closed=close(enumeration.fd);
    enumeration.fd=-1;
    if (rc<0 || closed<0) {
        last_error=rc<0?read_error:*__error();
        state=FAILED;
        *__error()=last_error;
    } else {
        state=EOF_SEEN;
        *__error()=entry_error;
    }
    return 0;
}
