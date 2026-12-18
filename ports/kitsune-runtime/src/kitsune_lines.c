/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original LC_ALL=C sort and uniq. Limits are checked before output. */
typedef unsigned long Size;
typedef unsigned char Byte;
extern int open(const char *,int,...);
extern int close(int);
extern long read(int,void *,Size);
extern long write(int,const void *,Size);
extern int *__error(void);
extern _Noreturn void _exit(int);

/* Use real eager imports in the tiny Darwin launcher profile. */
static __typeof__(&open) volatile call_open __attribute__((unused))=open;
#define open call_open
static __typeof__(&close) volatile call_close __attribute__((unused))=close;
#define close call_close
static __typeof__(&read) volatile call_read __attribute__((unused))=read;
#define read call_read
static __typeof__(&write) volatile call_write __attribute__((unused))=write;
#define write call_write
static __typeof__(&__error) volatile call___error __attribute__((unused))=__error;
#define __error call___error
static __typeof__(&_exit) volatile call__exit __attribute__((unused))=_exit;
#define _exit call__exit
enum { CAPACITY=262144, MAX_LINES=16384 };
struct Line { unsigned at,n; };
static Byte data[CAPACITY];
static struct Line lines[MAX_LINES];
static unsigned used,count;
static Size len(const char*s){Size n=0;while(s[n])++n;return n;}
static int eq(const char*a,const char*b){while(*a&&*a==*b){++a;++b;}return *a==*b;}
static int emit(int fd,const void *raw,Size n){
    const Byte*p=raw;
    while(n){
        long r=write(fd,p,n);
        if(r<0&&*__error()==4)continue;
        if(r<=0||(Size)r>n)return -1;
        p+=r;n-=(Size)r;
    }
    return 0;
}
static int issue(const char*s){(void)emit(2,s,len(s));return 1;}
static int add(unsigned start){
    if(count==MAX_LINES)return issue("too many input lines\n");
    lines[count++]=(struct Line){start,used-start};return 0;
}
static int load(int fd){
    Byte block[4096];unsigned start=used;
    for(;;){
        long n=read(fd,block,sizeof(block));
        if(n<0&&*__error()==4)continue;
        if(n<0||(Size)n>sizeof(block))return issue("input read failed\n");
        if(!n)return used!=start?add(start):0;
        for(long i=0;i<n;++i){
            if(block[i]=='\n'){if(add(start))return 1;start=used;}
            else if(used==CAPACITY)return issue("input exceeds memory limit\n");
            else data[used++]=block[i];
        }
    }
}
static int open_load(const char*name){
    int standard=eq(name,"-"), fd=standard?0:open(name,0);
    if(fd<0){issue(name);return issue(": cannot open input\n");}
    const int err=load(fd);
    const int close_err=standard?0:close(fd);
    return err?err:close_err<0?issue("input close failed\n"):0;
}
static int bytes(struct Line a,struct Line b){
    unsigned n=a.n<b.n?a.n:b.n;
    for(unsigned i=0;i<n;++i)if(data[a.at+i]!=data[b.at+i])return (int)data[a.at+i]-data[b.at+i];
    return (a.n>b.n)-(a.n<b.n);
}
static int line(struct Line x){return emit(1,data+x.at,x.n)||emit(1,"\n",1);}
#if LINES_CMD==1
struct Num { const Byte *integer,*frac; unsigned ni,nf; int sign; };
static int digit(Byte c){return c>='0'&&c<='9';}
static struct Num number(struct Line l){
    const Byte *s=data+l.at,*end=s+l.n;
    while(s!=end&&(*s==' '||*s=='\t'))++s;
    int sign=1;if(s!=end&&*s=='-'){sign=-1;++s;}
    while(s!=end&&*s=='0')++s;
    const Byte *base=s;while(s!=end&&digit(*s))++s;
    unsigned ni=(unsigned)(s-base);
    if(s!=end&&*s=='.')++s;
    const Byte *frac=s;while(s!=end&&digit(*s))++s;
    while(s>frac&&s[-1]=='0')--s;
    unsigned nf=(unsigned)(s-frac);
    return (struct Num){base,frac,ni,nf,ni||nf?sign:0};
}
static int num_order(struct Line a,struct Line b){
    const struct Num x=number(a),y=number(b);
    if(x.sign!=y.sign)return x.sign-y.sign;
    if(!x.sign)return 0;
    if(x.ni!=y.ni)return x.sign*((x.ni>y.ni)-(x.ni<y.ni));
    for(unsigned i=0;i<x.ni;++i)if(x.integer[i]!=y.integer[i])return x.sign*((int)x.integer[i]-(int)y.integer[i]);
    const unsigned n=x.nf>y.nf?x.nf:y.nf;
    for(unsigned i=0;i<n;++i){
        int a0=i<x.nf?x.frac[i]:'0',b0=i<y.nf?y.frac[i]:'0';
        if(a0!=b0)return x.sign*(a0-b0);
    }
    return 0;
}
static int numeric,reverse_order;
static int ordering(struct Line a,struct Line b){
    int r=numeric?num_order(a,b):0;
    if(!r)r=bytes(a,b);
    return reverse_order?-r:r;
}
static void swap(unsigned a,unsigned b){struct Line t=lines[a];lines[a]=lines[b];lines[b]=t;}
static void sift(unsigned root,unsigned n){
    for(;;){
        unsigned j=2*root+1;
        if(j>=n)return;
        if(j+1<n&&ordering(lines[j+1],lines[j])>0)++j;
        if(ordering(lines[j],lines[root])<=0)return;
        swap(j,root);root=j;
    }
}
static void sort(void){
    for(unsigned n=count/2;n>0;--n)sift(n-1,count);
    for(unsigned n=count;n>1;--n){swap(0,n-1);sift(0,n-1);}
}
static int command(int ac,char **av){
    int i=1,unique=0;
    for(;i<ac&&av[i][0]=='-'&&av[i][1];++i){
        if(eq(av[i],"--")){++i;break;}
        for(const char*s=av[i]+1;*s;++s){
            if(*s=='n')numeric=1;
            else if(*s=='r')reverse_order=1;
            else if(*s=='u')unique=1;
            else return issue("usage: sort [-nru] [file ...]\n");
        }
    }
    if(i==ac&&load(0))return 1;
    for(;i<ac;++i)if(open_load(av[i]))return 1;
    sort();
    for(unsigned j=0;j<count;++j){
        if(unique&&j&&!(numeric?num_order(lines[j-1],lines[j]):bytes(lines[j-1],lines[j])))continue;
        if(line(lines[j]))return 1;
    }
    return 0;
}
#elif LINES_CMD==2
static int prefix(unsigned n){
    char s[12];unsigned i=sizeof(s);s[--i]=' ';
    do {s[--i]=(char)('0'+n%10);n/=10;}while(n);
    return emit(1,s+i,sizeof(s)-i);
}
static int command(int ac,char **av){
    int i=1,counts=0,duplicate=0,single=0;
    for(;i<ac&&av[i][0]=='-'&&av[i][1];++i){
        if(eq(av[i],"--")){++i;break;}
        for(const char*s=av[i]+1;*s;++s){
            if(*s=='c')counts=1;
            else if(*s=='d')duplicate=1;
            else if(*s=='u')single=1;
            else return issue("usage: uniq [-cdu] [input]\n");
        }
    }
    if(ac-i>1)return issue("usage: uniq [-cdu] [input]\n");
    if(i==ac?load(0):open_load(av[i]))return 1;
    for(unsigned j=0;j<count;){
        unsigned k=j+1;while(k<count&&!bytes(lines[j],lines[k]))++k;
        if ((!duplicate||k-j>1)&&(!single||k-j==1)){
            if((counts&&prefix(k-j))||line(lines[j]))return 1;
        }
        j=k;
    }
    return 0;
}
#endif
_Noreturn void kitsune_lines(int argc,char **argv){_exit(command(argc,argv));__builtin_unreachable();}
