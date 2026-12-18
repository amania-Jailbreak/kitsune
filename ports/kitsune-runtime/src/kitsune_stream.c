/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original native Kitsune cat, head and tail. See docs/KITSUNE_STREAM_TOOLS.md. */

typedef unsigned long W;
typedef long I;

enum { CAT=1, HEAD=2, TAIL=3, BUFFER=4096, RING=512*1024 };
enum { EINTR_=4, EIO_=5, E2BIG_=7, ESPIPE_=29 };
enum { READ=3, WRITE=4, OPEN=5, CLOSE=6, MUNMAP=73, MMAP=197, LSEEK=199 };
enum { SET=0, CUR=1, END=2 };

#ifndef KITSUNE_STREAM
#error choose KITSUNE_STREAM=1 for cat, 2 for head, or 3 for tail
#endif
_Static_assert(KITSUNE_STREAM>=CAT&&KITSUNE_STREAM<=TAIL,"invalid stream tool");

static I sys(W nr,W a,W b,W c,W d,W e,W f){
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0)
        : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16) : "cc","memory");
    return (I)x0;
}
static I call(W nr,W a,W b,W c){return sys(nr,a,b,c,0,0,0);}
static W smaller(W a,W b){return a<b?a:b;}
static I take(W fd,unsigned char *p,W n){
    I r;
    do r=call(READ,fd,(W)p,n);while(r==-EINTR_);
    return r>=0&&(W)r>n?-EIO_:r;
}
static I put(W fd,const void *data,W n){
    const unsigned char *p=data;
    while(n){
        I r=call(WRITE,fd,(W)p,n);
        if(r==-EINTR_)continue;
        if(r<0)return r;
        if(!r||(W)r>n)return -EIO_;
        p+=r;n-=(W)r;
    }
    return 0;
}
static I text(W fd,const char *s){
    W n=0;while(s[n])++n;return put(fd,s,n);
}
static const char *tool(void){
    return KITSUNE_STREAM==CAT?"cat":KITSUNE_STREAM==HEAD?"head":"tail";
}
static void append(char *b,W *used,W limit,const char *s){
    while(*s&&*used<limit)b[(*used)++]=*s++;
}
static void error(const char *operand,const char *op,I r){
    char message[1152], digits[20];
    W used=0,n=(W)-r,i=sizeof digits;
    append(message,&used,sizeof message,tool());
    append(message,&used,sizeof message,": ");
    // Leave space for the operation and errno even for an oversized path.
    append(message,&used,1027,operand);
    append(message,&used,sizeof message,": ");
    append(message,&used,sizeof message,op);
    append(message,&used,sizeof message," (errno ");
    do{digits[--i]=(char)('0'+n%10);n/=10;}while(n);
    while(i<sizeof digits)message[used++]=digits[i++];
    append(message,&used,sizeof message,")\n");
    (void)put(2,message,used);
}
static void usage(void){
    if(KITSUNE_STREAM==CAT)(void)text(2,"usage: cat [-u] [file ...]\n");
    else if(KITSUNE_STREAM==HEAD)(void)text(2,"usage: head [-n lines | -c bytes] [file ...]\n");
    else (void)text(2,"usage: tail [-n [+|-]lines | -c [+|-]bytes] [file ...]\n");
}

struct options {W count;int bytes,from_start;};
static int amount(const char *s,struct options *o){
    o->from_start=0;
    if(*s=='+'||*s=='-'){
        if(KITSUNE_STREAM==HEAD&&*s=='-')return 0;
        o->from_start=KITSUNE_STREAM==TAIL&&*s=='+';
        ++s;
    }
    if(*s<'0'||*s>'9')return 0;
    W n=0;
    for(;*s;++s){
        if(*s<'0'||*s>'9')return 0;
        W d=(W)(*s-'0');
        if(n>(~(W)0-d)/10)return 0;
        n=n*10+d;
    }
    o->count=n;
    return 1;
}
static int dash(const char *s){return s[0]=='-'&&!s[1];}
static I stream(W fd,W limit){
    unsigned char buffer[BUFFER];
    while(limit){
        I n=take(fd,buffer,smaller(limit,sizeof buffer));
        if(n<=0)return n;
        I r=put(1,buffer,(W)n);
        if(r<0)return r;
        limit-=(W)n;
    }
    return 0;
}

static I head_lines(W fd,W left){
    if(!left)return 0;
    unsigned char buffer[BUFFER];
    I seekable=call(LSEEK,fd,0,CUR);
    if(seekable<0&&seekable!=-ESPIPE_)return seekable;
    W batch=seekable<0?1:sizeof buffer;
    while(left){
        I n=take(fd,buffer,batch);
        if(n<=0)return n;
        W i=0;
        for(;i<(W)n;++i)
            if(buffer[i]=='\n'&&!--left){++i;break;}
        if(i<(W)n){
            I r=call(LSEEK,fd,(W)((I)i-n),CUR);
            if(r<0)return r;
        }
        I r=put(1,buffer,i);if(r<0)return r;
    }
    return 0;
}

/* tail +N consumes N-1 bytes/lines and copies all bytes after that boundary. */
static I tail_from_start(W fd,struct options o){
    W skip=o.count?o.count-1:0;
    unsigned char buffer[BUFFER];
    while(skip){
        I n=take(fd,buffer,o.bytes?smaller(skip,sizeof buffer):sizeof buffer);
        if(n<=0)return n;
        if(o.bytes){skip-=(W)n;continue;}
        W i=0;
        for(;i<(W)n;++i)if(buffer[i]=='\n'&&!--skip){++i;break;}
        if(!skip){
            I rc=put(1,buffer+i,(W)n-i);
            if(rc<0)return rc;
        }
    }
    return stream(fd,~(W)0);
}

/* Exactly fill a known seekable span or fail; a changing input is not silently
 * treated as a shorter file. */
static I read_at(W fd,W pos,unsigned char *b,W count){
    I offset=call(LSEEK,fd,pos,SET);
    if(offset<0)return offset;
    if((W)offset!=pos)return -EIO_;
    W done=0;
    while(done<count){
        I n=take(fd,b+done,count-done);
        if(n<=0)return n?n:-EIO_;
        done+=(W)n;
    }
    return 0;
}

static I tail_file(W fd,W start,W end,struct options o){
    W pos=end;
    if(o.bytes)pos=end-smaller(o.count,end-start);
    else {
        unsigned char b[BUFFER];
        W left=o.count;
        int final_byte=1;
        while(pos>start){
            W n=smaller(pos-start,sizeof b);pos-=n;
            I r=read_at(fd,pos,b,n);
            if(r<0)return r;
            W i=n;
            if(final_byte){final_byte=0;if(b[i-1]=='\n')--i;}
            while(i){
                unsigned char c=b[--i];
                if(c=='\n'&&!--left){pos+=i+1;goto selected;}
            }
        }
    }
selected:;
    I offset=call(LSEEK,fd,pos,SET);
    if(offset<0)return offset;
    return stream(fd,end-pos);
}

/* POSIX-style finite snapshot of a nonseekable input, bounded in memory.
 * A suffix whose opening line cannot fit is refused instead of truncated. */
static I tail_pipe(W fd,struct options o){
    W cap=o.bytes?smaller(o.count,RING):RING;
    I addr=sys(MMAP,0,cap,3,0x1002,~(W)0,0);
    if(addr<0)return addr;
    unsigned char *ring=(unsigned char *)(W)addr;
    unsigned char b[BUFFER];
    W next=0,have=0;
    int dropped=0;
    I r;
    while((r=take(fd,b,sizeof b))>0){
        W n=(W)r;
        if(n>cap-have)dropped=1;
        have=smaller(cap,have+n);
        for(W i=0;i<n;++i){
            ring[next++]=b[i];
            if(next==cap)next=0;
        }
    }
    W start=(next+cap-have)%cap;
    if(!r&&o.bytes&&dropped&&o.count>cap)r=-E2BIG_;
    if(r==0&&!o.bytes&&have){
        W i=have,left=o.count;
        if(ring[(start+i-1)%cap]=='\n')--i;
        while(i){
            unsigned char c=ring[(start+--i)%cap];
            if(c=='\n'&&!--left){start=(start+i+1)%cap;have-=i+1;break;}
        }
        if(left&&dropped)r=-E2BIG_;
    }
    if(!r){
        W first=smaller(have,cap-start);
        r=put(1,ring+start,first);
        if(!r)r=put(1,ring,have-first);
    }
    I unmap=call(MUNMAP,(W)addr,cap,0);
    return r?r:unmap;
}

static I run(W fd,struct options o){
    if(KITSUNE_STREAM==CAT)return stream(fd,~(W)0);
    if(KITSUNE_STREAM==HEAD)return o.bytes?stream(fd,o.count):head_lines(fd,o.count);
    if(o.from_start)return tail_from_start(fd,o);
    if(!o.count)return 0;
    I start=call(LSEEK,fd,0,CUR);
    if(start==-ESPIPE_)return tail_pipe(fd,o);
    if(start<0)return start;
    I end=call(LSEEK,fd,0,END);
    if(end<0)return end;
    return end<start?0:tail_file(fd,(W)start,(W)end,o);
}

__attribute__((noreturn)) void kitsune_stream(W argc,const char **argv){
    W i=1;
    int status=0;
    struct options o={10,0,0};
    for(;i<argc&&argv[i][0]=='-'&&argv[i][1];++i){
        const char *a=argv[i];
        if(a[1]=='-'&&!a[2]){++i;break;}
        if(KITSUNE_STREAM==CAT){if(a[1]=='u'&&!a[2])continue;goto invalid;}
        if(a[1]!='n'&&a[1]!='c')goto invalid;
        o.bytes=a[1]=='c';
        const char *n=a+2;
        if(!*n){if(++i>=argc)goto invalid;n=argv[i];}
        if(!amount(n,&o))goto invalid;
    }
    if(i==argc){
        I r=run(0,o);
        if(r<0){error("standard input","stream error",r);status=1;}
    }else{
        const int headers=KITSUNE_STREAM!=CAT&&argc-i>1;
        int header=0;
        for(;i<argc;++i){
            const char *name=argv[i];
            int inherited=dash(name);
            I fd=inherited?0:call(OPEN,(W)name,0,0);
            const char *label=inherited?"standard input":name;
            if(fd<0){error(label,"open",fd);status=1;continue;}
            I r=0;
            if(headers){
                if(header)r=text(1,"\n");
                if(!r)r=text(1,"==> ");
                if(!r)r=text(1,label);
                if(!r)r=text(1," <==\n");
                header=1;
            }
            if(!r)r=run((W)fd,o);
            I closed=inherited?0:call(CLOSE,(W)fd,0,0);
            if(r<0){error(label,"stream error",r);status=1;}
            else if(closed<0){error(label,"close",closed);status=1;}
        }
    }
    goto done;
invalid:
    usage();status=1;
done:
    (void)call(1,(W)status,0,0);
    __builtin_unreachable();
}
