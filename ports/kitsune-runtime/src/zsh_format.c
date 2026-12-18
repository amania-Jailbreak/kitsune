/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original integer/byte C printf subset. Floating point, wide-character,
 * positional parameters, %n, and extensions fail with EINVAL. */
typedef unsigned long size;
typedef unsigned long long u64;
typedef __builtin_va_list Args;
typedef struct KitsuneStream Stream;
extern int *__error(void);
extern _Noreturn void _exit(int);
extern size fwrite(const void *,size,size,Stream *);
extern Stream *kitsune_stdio_standard(unsigned);

enum { MAX_RESULT=2147483647, E_INVAL=22, E_OVERFLOW=84 };
enum { ZERO=1, LEFT=2, PLUS=4, SPACE=8, ALT=16 };
enum Length { NORMAL, HH, H, L, LL, J, Z, T, CAPITAL_L };
struct output { char *text; size capacity, total; Stream *stream; int failure; };

static int grow(struct output *o,size n) {
    if (o->failure) return 0;
    if (n>(size)MAX_RESULT-o->total) {o->failure=E_OVERFLOW;return 0;}
    return 1;
}
static void emit(struct output *o,const char *p,size n) {
    if (!grow(o,n)) return;
    if (o->stream) {
        if (n && fwrite(p,1,n,o->stream)!=n) {o->failure=*__error();if (!o->failure)o->failure=5;return;}
    } else if (o->capacity && o->total<o->capacity-1) {
        size room=o->capacity-1-o->total;
        size copy=n<room?n:room;
        for(size i=0;i<copy;++i)o->text[o->total+i]=p[i];
    }
    o->total+=n;
}
static void repeat(struct output *o,char ch,size n) {
    if (!grow(o,n)) return;
    if (!o->stream) {
        if (o->capacity && o->total<o->capacity-1) {
            size room=o->capacity-1-o->total;
            size copy=n<room?n:room;
            for(size i=0;i<copy;++i)o->text[o->total+i]=ch;
        }
        o->total+=n;
        return;
    }
    char chunk[64];
    for(size i=0;i<sizeof(chunk);++i)chunk[i]=ch;
    while(n&&!o->failure){size k=n<sizeof(chunk)?n:sizeof(chunk);emit(o,chunk,k);n-=k;}
}
static int read_number(const char **fmt,struct output *o) {
    int n=0;
    while (**fmt>='0' && **fmt<='9') {
        int d=**fmt-'0';
        if (n>(MAX_RESULT-d)/10){o->failure=E_OVERFLOW;return 0;}
        n=n*10+d; ++*fmt;
    }
    return n;
}
static u64 unsigned_arg(Args *arg,enum Length len) {
    switch(len) {
    case HH:return (unsigned char)__builtin_va_arg(*arg,int);
    case H:return (unsigned short)__builtin_va_arg(*arg,int);
    case L:case J:case Z:case T:return __builtin_va_arg(*arg,unsigned long);
    case LL:return __builtin_va_arg(*arg,unsigned long long);
    default:return __builtin_va_arg(*arg,unsigned int);
    }
}
static long long signed_arg(Args *arg,enum Length len) {
    switch(len) {
    case HH:return (signed char)__builtin_va_arg(*arg,int);
    case H:return (short)__builtin_va_arg(*arg,int);
    case L:case J:case Z:case T:return __builtin_va_arg(*arg,long);
    case LL:return __builtin_va_arg(*arg,long long);
    default:return __builtin_va_arg(*arg,int);
    }
}
static void text_field(struct output *o,const char *s,size n,size width,unsigned flags) {
    size pad=width>n?width-n:0;
    if (!(flags&LEFT))repeat(o,' ',pad);
    emit(o,s,n);
    if (flags&LEFT)repeat(o,' ',pad);
}
static void number(struct output *o,u64 value,unsigned base,int upper,int negative,
                   int signed_type,int pointer,size width,int precision,unsigned flags) {
    const char *alphabet=upper?"0123456789ABCDEF":"0123456789abcdef";
    char digits[65], *p=digits+sizeof(digits);
    char prefix[3];
    size head=0;
    u64 original=value;
    if (value || precision!=0 || pointer) {
        do { *--p=alphabet[value%base];value/=base; } while(value);
    }
    size n=(size)(digits+sizeof(digits)-p);
    if (negative)prefix[head++]='-';
    else if (signed_type && (flags&PLUS))prefix[head++]='+';
    else if (signed_type && (flags&SPACE))prefix[head++]=' ';
    if (pointer || ((flags&ALT)&&base==16&&original)) {
        prefix[head++]='0';prefix[head++]=upper?'X':'x';
    }
    size zeroes=precision>=0 && (size)precision>n?(size)precision-n:0;
    if ((flags&ALT)&&base==8&&!zeroes&&(!n||*p!='0'))++zeroes;
    size content=head+zeroes+n;
    size pad=width>content?width-content:0;
    if ((flags&ZERO)&&!(flags&LEFT)&&precision<0){zeroes+=pad;pad=0;}
    if (!(flags&LEFT))repeat(o,' ',pad);
    emit(o,prefix,head);
    repeat(o,'0',zeroes);
    emit(o,p,n);
    if (flags&LEFT)repeat(o,' ',pad);
}

static int format(struct output *o,const char *f,Args *arg) {
    while (*f&&!o->failure) {
        if (*f!='%') {
            const char *begin=f;
            while (*f&&*f!='%')++f;
            emit(o,begin,(size)(f-begin));
            continue;
        }
        ++f;
        if (*f=='%'){emit(o,f++,1);continue;}
        unsigned flags=0;
        for (;;) {
            unsigned bit=*f=='0'?ZERO:*f=='-'?LEFT:*f=='+'?PLUS:*f==' '?SPACE:*f=='#'?ALT:0;
            if(!bit)break;
            flags|=bit;++f;
        }
        size width=0;
        if (*f=='*') {
            int dynamic=__builtin_va_arg(*arg,int);++f;
            if (dynamic<0){flags|=LEFT;width=(size)(-(long)dynamic);}
            else width=(size)dynamic;
        } else width=(size)read_number(&f,o);
        int precision=-1;
        if (*f=='.') {
            ++f;
            if (*f=='*'){precision=__builtin_va_arg(*arg,int);++f;if(precision<0)precision=-1;}
            else precision=read_number(&f,o);
        }
        enum Length len=NORMAL;
        switch (*f) {
        case 'h':++f;len=H;if(*f=='h'){++f;len=HH;}break;
        case 'l':++f;len=L;if(*f=='l'){++f;len=LL;}break;
        case 'j':++f;len=J;break;
        case 'z':++f;len=Z;break;
        case 't':++f;len=T;break;
        case 'L':++f;len=CAPITAL_L;break;
        default:break;
        }
        if (o->failure) break;
        char c=*f;
        if (!c || len==CAPITAL_L){o->failure=E_INVAL;break;}
        ++f;
        if(c=='c'&&len==NORMAL) {
            char ch=(char)(unsigned char)__builtin_va_arg(*arg,int);
            text_field(o,&ch,1,width,flags);
        } else if(c=='s'&&len==NORMAL) {
            const char *p=__builtin_va_arg(*arg,const char *);
            if(!p)p="(null)";
            size n=0;
            while((precision<0 || n<(size)precision)&&p[n])++n;
            text_field(o,p,n,width,flags);
        } else if(c=='p'&&len==NORMAL) {
            u64 p=(size)__builtin_va_arg(*arg,void *);
            number(o,p,16,0,0,0,1,width,precision,flags);
        } else if(c=='d'||c=='i') {
            long long n=signed_arg(arg,len);
            u64 magnitude=n<0?0-(u64)n:(u64)n;
            number(o,magnitude,10,0,n<0,1,0,width,precision,flags);
        } else if(c=='u'||c=='o'||c=='x'||c=='X') {
            unsigned base=c=='o'?8:c=='u'?10:16;
            number(o,unsigned_arg(arg,len),base,c=='X',0,0,0,width,precision,flags);
        } else o->failure=E_INVAL;
    }
    if (!o->stream&&o->capacity)
        o->text[o->total<o->capacity?o->total:o->capacity-1]=0;
    if (o->failure){ *__error()=o->failure;return -1; }
    return (int)o->total;
}
static int memory_format(char *dst,size length,const char *f,Args source) {
    if (length&&!dst){*__error()=E_INVAL;return -1;}
    struct output o={.text=dst,.capacity=length};
    Args args;
    __builtin_va_copy(args,source);
    int result=format(&o,f,&args);
    __builtin_va_end(args);
    return result;
}
int vsnprintf(char *dst,size n,const char *f,Args a){return memory_format(dst,n,f,a);}
int snprintf(char *dst,size n,const char *f,...){
    Args a;__builtin_va_start(a,f);int r=vsnprintf(dst,n,f,a);__builtin_va_end(a);return r;
}
int vsprintf(char *dst,const char *f,Args a){return memory_format(dst,(size)-1,f,a);}
int sprintf(char *dst,const char *f,...){
    Args a;__builtin_va_start(a,f);int r=vsprintf(dst,f,a);__builtin_va_end(a);return r;
}
int vfprintf(Stream *stream,const char *f,Args source) {
    if (!stream){*__error()=9;return -1;}
    struct output o={.stream=stream};
    Args a;
    __builtin_va_copy(a,source);
    int r=format(&o,f,&a);
    __builtin_va_end(a);
    return r;
}
int fprintf(Stream *s,const char *f,...){
    Args a;__builtin_va_start(a,f);int r=vfprintf(s,f,a);__builtin_va_end(a);return r;
}
int vprintf(const char *f,Args a){return vfprintf(kitsune_stdio_standard(1),f,a);}
int printf(const char *f,...){
    Args a;__builtin_va_start(a,f);int r=vprintf(f,a);__builtin_va_end(a);return r;
}
int __vsprintf_chk(char *dst,int flags,size bound,const char *f,Args a) {
    (void)flags;
    /* Measure without a destination first. The supported conversions do
     * not mutate arguments, so the second pass can safely render them. */
    int r=memory_format(0,0,f,a);
    if ((r>=0 && (size)r>=bound) ||
        (r<0 && *__error()==E_OVERFLOW && bound!=(size)-1))
        _exit(134); /* Original runtime fortify policy: immediate exit. */
    if (r<0) return r;
    return memory_format(dst,bound,f,a);
}
int __sprintf_chk(char *dst,int flags,size bound,const char *f,...){
    Args a;__builtin_va_start(a,f);int r=__vsprintf_chk(dst,flags,bound,f,a);__builtin_va_end(a);return r;
}
