// SPDX-License-Identifier: MIT OR Apache-2.0
// Original C-locale text commands. No host utility or libc implementation copied.
typedef unsigned long Size;
typedef unsigned char Byte;
enum { EINTR_K = 4, LINE_MAX_K = 65536 };
extern int open(const char *, int, ...);
extern int close(int);
extern long read(int, void *, Size), write(int, const void *, Size);
extern void _exit(int);
#ifdef __APPLE__
extern int *__error(void);
#else
extern int *__errno_location(void);
#define __error __errno_location
#endif
#define BIND(name) static __typeof__(&name) volatile sys_##name = name
#if defined(K_GREP) || defined(K_CUT)
BIND(open); BIND(close);
#endif
BIND(read); BIND(write); BIND(_exit); BIND(__error);

static Size len(const char *s) { Size n=0; while(s[n]) ++n; return n; }
static int put(int fd, const void *data, Size n) {
    const Byte *p=data;
    while(n) {
        long z=sys_write(fd,p,n);
        if(z<0 && *sys___error()==EINTR_K) continue;
        if(z<=0 || (Size)z>n) return -1;
        p+=z; n-=(Size)z;
    }
    return 0;
}
static long get(int fd, void *p, Size n) {
    long z;
    do { z=sys_read(fd,p,n); } while(z<0 && *sys___error()==EINTR_K);
    return z;
}
static int str(int fd, const char *s) { return put(fd,s,len(s)); }
static int equal(const char *a,const char *b) {
    while(*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}

#if defined(K_GREP) || defined(K_CUT)
typedef struct { int fd; Size i,n; Byte buf[1024]; } Input;
static Byte record[LINE_MAX_K+1];
// Returns one record (without LF), EOF, read failure, or length-limit failure.
static int line(Input *in, Size *length) {
    Size n=0;
    for(;;) {
        if(in->i==in->n) {
            long r=get(in->fd,in->buf,sizeof(in->buf));
            if(r<0) return -1;
            if(!r) { *length=n; return n!=0; }
            in->i=0; in->n=(Size)r;
        }
        Byte b=in->buf[in->i++];
        if(b=='\n') { *length=n; return 1; }
        if(n==LINE_MAX_K) return -2;
        record[n++]=b;
    }
}
static void file_error(const char *name, int code) {
    str(2,name); str(2,code==-2?": record exceeds 65536 bytes\n":": input error\n");
}
#endif

#ifdef K_GREP
typedef struct { int magic; Size nsub; const char *end; void *program; } Regex;
typedef struct { long long begin,end; } Match;
#ifdef __APPLE__
extern int regcomp(Regex *, const char *, int), regexec(const Regex *,const char *,Size,Match *,int);
extern void regfree(Regex *);
#else
extern int k_regcomp(Regex *, const char *, int), k_regexec(const Regex *,const char *,Size,Match *,int);
extern void k_regfree(Regex *);
#define regcomp k_regcomp
#define regexec k_regexec
#define regfree k_regfree
#endif
BIND(regcomp); BIND(regexec); BIND(regfree);
static int num(Size n) {
    char b[3*sizeof(n)]; Size i=sizeof(b);
    do { b[--i]=(char)('0'+n%10); n/=10; } while(n);
    return put(1,b+i,sizeof(b)-i);
}
static Byte lower(Byte b) { return b>='A' && b<='Z' ? (Byte)(b+('a'-'A')) : b; }
static int fixed(const char *pattern, Size end, int icase) {
    Size n=len(pattern);
    if(n>end) return 0;
    for(Size i=0; i<=end-n; ++i) {
        Size j=0;
        for(;j<n;++j) {
            Byte a=record[i+j], b=(Byte)pattern[j];
            if(icase) { a=lower(a); b=lower(b); }
            if(a!=b) break;
        }
        if(j==n) return 1;
    }
    return 0;
}
static int command(int argc,char **argv) {
    int i=1, literal=0, icase=0, invert=0, numbered=0, count=0, any=0, status=0;
    for(; i<argc && argv[i][0]=='-' && argv[i][1]; ++i) {
        if(equal(argv[i],"--")) { ++i; break; }
        for(const char *p=argv[i]+1;*p;++p) switch(*p) {
        case 'F': literal=1; break; case 'E': literal=0; break;
        case 'i': icase=1; break; case 'v': invert=1; break;
        case 'n': numbered=1; break; case 'c': count=1; break;
        default: goto usage;
        }
    }
    if(i>=argc) goto usage;
    const char *pattern=argv[i++];
    Regex rx;
    if(!literal && sys_regcomp(&rx,pattern,1|(icase?2:0)|4)) {
        str(2,"grep: invalid or unsupported ERE\n"); return 2;
    }
    int multiple=argc-i>1;
    do {
        const char *operand=i<argc?argv[i]:"-";
        int input=equal(operand,"-"), fd=input?0:sys_open(operand,0);
        Size lineno=0,matches=0,n;
        if(fd<0) { file_error(operand,-1); status=2; continue; }
        Input r; r.fd=fd; r.i=0; r.n=0;
        int rc;
        while((rc=line(&r,&n))>0) {
            if(lineno==~(Size)0) { status=2; break; }
            ++lineno;
            Match span={0,(long long)n};
            int re=literal?(fixed(pattern,n,icase)?0:1):
                sys_regexec(&rx,(const char *)record,1,&span,4);
            if(re!=0 && re!=1) { str(2,"grep: ERE evaluation failed\n"); status=2; break; }
            if((re==0)==invert) continue;
            any=1; ++matches;
            if(!count && ((multiple&&(str(1,operand)||str(1,":"))) ||
                          (numbered&&(num(lineno)||str(1,":"))) ||
                          put(1,record,n)||str(1,"\n"))) { status=2; break; }
        }
        if(rc<0) { file_error(operand,rc); status=2; }
        if(!input && sys_close(fd)<0) { file_error(operand,-1); status=2; }
        if(count && ((multiple&&(str(1,operand)||str(1,":")))||num(matches)||str(1,"\n"))) status=2;
    } while(++i<argc);
    if(!literal) sys_regfree(&rx);
    return status?status:!any;
usage:
    str(2,"usage: grep [-EFicnv] [--] pattern [file ...]\n");
    return 2;
}
#endif

#ifdef K_CUT
static Byte selected[LINE_MAX_K+2];
static Size number(const char **p) {
    Size n=0;
    while(**p>='0' && **p<='9') {
        unsigned d=(unsigned)(*(*p)++-'0');
        if(n>LINE_MAX_K/10 || n*10+d>LINE_MAX_K) n=LINE_MAX_K+1;
        else n=n*10+d;
    }
    return n;
}
static int list(const char *p) {
    for(;;) {
        Size a,b;
        if(*p=='-') {
            ++p; a=1; b=number(&p);
            if(!b) return -1;
        } else {
            a=number(&p);
            if(!a) return -1;
            b=a;
            if(*p=='-') {
                ++p;
                if(*p>='0'&&*p<='9') { b=number(&p); if(!b) return -1; }
                else b=LINE_MAX_K+1;
            }
        }
        if(a>b) return -1;
        for(Size i=a;i<=b;++i) selected[i]=1;
        if(!*p) return 0;
        if(*p++!=',') return -1;
    }
}
static int field_line(Size n,Byte delim,int suppress) {
    Size first=0;
    while(first<n && record[first]!=delim) ++first;
    if(first==n) return suppress?0:(put(1,record,n)||str(1,"\n"));
    Size src=0, dest=0, field=1; int have=0;
    for(Size pos=0;pos<=n;++pos) {
        if(pos!=n && record[pos]!=delim) continue;
        if(selected[field]) {
            if(have) record[dest++]=delim;
            for(Size k=src;k<pos;++k) record[dest++]=record[k];
            have=1;
        }
        ++field; src=pos+1;
    }
    return put(1,record,dest)||str(1,"\n");
}
static int command(int argc,char **argv) {
    int i=1,kind=0,suppress=0,has_delim=0,status=0;
    Byte delim='\t';
    for(;i<argc && argv[i][0]=='-' && argv[i][1];++i) {
        const char *option=argv[i]+1;
        if(equal(option,"-")) { ++i; break; }
        while(*option=='s') { suppress=1; ++option; }
        if(!*option) continue;
        if(*option!='b' && *option!='c' && *option!='f' && *option!='d') goto usage;
        int c=*option++;
        if(!*option) { if(++i>=argc) goto usage; option=argv[i]; }
        if(c=='d') {
            if(!*option || option[1]) goto usage;
            delim=(Byte)*option; has_delim=1;
        } else {
            if(kind || list(option)) goto usage;
            kind=c;
        }
    }
    if(!kind || (kind!='f' && (has_delim||suppress))) goto usage;
    do {
        const char *operand=i<argc?argv[i]:"-";
        int input=equal(operand,"-"), fd=input?0:sys_open(operand,0);
        if(fd<0) { file_error(operand,-1); status=1; continue; }
        Input r; r.fd=fd; r.i=0; r.n=0;
        Size n;
        int rc;
        while((rc=line(&r,&n))>0) {
            if(kind=='f') {
                if(field_line(n,delim,suppress)) { status=1; break; }
            } else {
                Size dest=0;
                for(Size j=0;j<n;++j) if(selected[j+1]) record[dest++]=record[j];
                if(put(1,record,dest)||str(1,"\n")) { status=1; break; }
            }
        }
        if(rc<0) { file_error(operand,rc); status=1; }
        if(!input && sys_close(fd)<0) { file_error(operand,-1); status=1; }
    } while(++i<argc);
    return status;
usage:
    str(2,"usage: cut {-b list|-c list|-f list [-d byte] [-s]} [file ...]\n");
    return 1;
}
#endif

#ifdef K_TR
enum { SET_MAX=4096 };
typedef struct { Byte bytes[SET_MAX]; Size n; } Set;
static Set left,right;
static int atom(const char **p) {
    unsigned c=(Byte)**p;
    if(!c) return -1;
    ++*p;
    if(c=='[' && (**p==':'||**p=='.'||**p=='=')) return -1;
    if(c!='\\') return (int)c;
    c=(Byte)**p;
    if(!c) return -1;
    ++*p;
    switch(c) {
    case 'a': return 7; case 'b': return 8; case 'f': return 12; case 'n': return 10;
    case 'r': return 13; case 't': return 9; case 'v': return 11; case '\\': return 92;
    default: break;
    }
    if(c>='0' && c<='7') {
        c-='0';
        for(int i=1;i<3 && **p>='0' && **p<='7';++i) c=c*8+(unsigned)(*(*p)++-'0');
        return c<=255?(int)c:-1;
    }
    return (int)c;
}
static int parse(Set *s,const char *p) {
    while(*p) {
        int lo=atom(&p), hi=lo;
        if(lo<0) return -1;
        if(*p=='-' && p[1]) { ++p; hi=atom(&p); }
        if(lo>hi || (Size)(hi-lo+1)>SET_MAX-s->n) return -1;
        for(int i=lo;i<=hi;++i) s->bytes[s->n++]=(Byte)i;
    }
    return 0;
}
static int command(int argc,char **argv) {
    int i=1, del=0, squeeze=0, complement=0, truncate=0;
    while(i<argc && argv[i][0]=='-' && argv[i][1]) {
        const char *p=argv[i++]+1;
        if(equal(p,"-")) break;
        for(;*p;++p) switch(*p) {
        case 'd': del=1; break; case 's': squeeze=1; break;
        case 'c': case 'C': complement=1; break; case 't': truncate=1; break;
        default: goto usage;
        }
    }
    int operands=argc-i;
    if(operands<1 || operands>2 || (del && operands!=(squeeze?2:1)) ||
        (!del && !squeeze && operands!=2) || (truncate&&(del||operands!=2))) goto usage;
    if(parse(&left,argv[i]) || (operands==2 && parse(&right,argv[i+1]))) goto usage;
    if(operands==2 && !del && !right.n && !truncate && (left.n||complement)) goto usage;
    volatile Byte mask[256], squ[256]; Byte map[256];
    for(unsigned k=0;k<256;++k) { mask[k]=0; squ[k]=0; map[k]=(Byte)k; }
    for(Size k=0;k<left.n;++k) mask[left.bytes[k]]=1;
    if(complement) {
        left.n=0;
        for(unsigned k=0;k<256;++k) {
            mask[k]=(Byte)!mask[k];
            if(mask[k]) left.bytes[left.n++]=(Byte)k;
        }
    }
    if(!del && operands==2)
        for(Size k=0;k<left.n;++k) {
            if(k>=right.n && truncate) break;
            map[left.bytes[k]]=right.bytes[k<right.n?k:right.n-1];
        }
    if(squeeze) {
        const Set *last=operands==2?&right:&left;
        for(Size k=0;k<last->n;++k) squ[last->bytes[k]]=1;
    }
    Byte data[2048]; int last=-1;
    long n;
    while((n=get(0,data,sizeof(data)))>0) {
        Size dest=0;
        for(long k=0;k<n;++k) {
            Byte b=data[k];
            if(del&&mask[b]) continue;
            b=map[b];
            if(squ[b]&&last==b) continue;
            data[dest++]=b; last=b;
        }
        if(put(1,data,dest)) { str(2,"tr: output error\n"); return 1; }
    }
    if(n<0) { str(2,"tr: input error\n"); return 1; }
    return 0;
usage:
    str(2,"usage: tr [-cCdst] SET1 [SET2] (byte sets/ranges only; no classes)\n");
    return 1;
}
#endif

#ifdef __APPLE__
__attribute__((noreturn)) void entry(int argc,char **argv) __asm__("_main");
__attribute__((noreturn)) void entry(int argc,char **argv) {
    sys__exit(command(argc,argv));
    __builtin_unreachable();
}
#else
int main(int argc,char **argv) { return command(argc,argv); }
#endif
