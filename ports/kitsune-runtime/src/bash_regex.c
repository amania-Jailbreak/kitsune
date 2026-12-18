// SPDX-License-Identifier: MIT OR Apache-2.0
// Original bounded, single-byte C-locale Darwin arm64 ERE runtime.
typedef unsigned long Size;
typedef long long Offset;
typedef unsigned char Byte;
typedef struct Program Program;
typedef struct { int magic; Size nsub; const char *end; Program *program; } Regex;
typedef struct { Offset begin, end; } Match;
_Static_assert(sizeof(Regex)==32 && __builtin_offsetof(Regex,nsub)==8
    && __builtin_offsetof(Regex,program)==24 && sizeof(Match)==16, "Darwin regex ABI");
extern void *malloc(Size);
extern void free(void *);

enum { RX_EXT=1, RX_ICASE=2, RX_NOSUB=4, RX_NEWLINE=8, RX_LITERAL=16,
       RX_NOTBOL=1, RX_NOTEOL=2, RX_STARTEND=4 };
enum { NO_SYS=-1, NOMATCH=1, BADPAT=2, ECOLLATE=3, ECTYPE=4, EESCAPE=5,
       EBRACK=7, EPAREN=8, EBRACE=9, BADBR=10, ERANGE=11, ESPACE=12,
       BADRPT=13, INVARG=16, ILLSEQ=17 };
enum { MAGIC=0x4b535258, NODES=384, CODE=2048, CAPTURES=16, LOOPS=32,
       PATH_STACK=256, INPUT_CAP=131072, STEP_CAP=1000000, DUP_MAX=255 };
enum { EMPTY, BYTESET, DOT, BOL, EOL, EDGE, SEQ, ALT, GROUP, REPEAT, ACCEPT,
       FORK, LOOP, SAVE };
typedef struct { int kind, a, b, lo, hi; Byte bits[32]; } Node;
typedef struct { int kind, next, other, data; } Ins;
struct Program {
    int flags, nodes, count, nsub, loops, begin;
    Node pool[NODES];
    Ins code[CODE];
};
typedef struct { const Byte *at; Program *p; int err; } Parse;
static int digit(unsigned c) { return c>='0' && c<='9'; }
static int lower(unsigned c) { return c>='a' && c<='z'; }
static int upper(unsigned c) { return c>='A' && c<='Z'; }
static int alpha(unsigned c) { return lower(c)||upper(c); }
static int word(unsigned c) { return alpha(c)||digit(c)||c=='_'; }
static int space(unsigned c) { return c==' ' || (c>=9 && c<=13); }
static int exact(const Byte *p, Size n, const char *s) {
    Size i=0;
    while (i<n && s[i] && p[i]==(Byte)s[i]) ++i;
    return i==n && !s[i];
}

static int node(Parse *s, int kind, int a, int b) {
    if (s->p->nodes==NODES) { s->err=ESPACE; return -1; }
    int k=s->p->nodes++;
    Node *n=&s->p->pool[k];
    n->kind=kind; n->a=a; n->b=b; n->lo=n->hi=0;
    for (unsigned i=0;i<sizeof(n->bits);++i) n->bits[i]=0;
    return k;
}
static void add_bit(Node *n, unsigned c) { n->bits[c/8] |= (Byte)(1u<<(c%8)); }
static void add(Parse *s, Node *n, unsigned c) {
    add_bit(n,c);
    if (s->p->flags & RX_ICASE) {
        if (lower(c)) add_bit(n,c-'a'+'A');
        else if (upper(c)) add_bit(n,c-'A'+'a');
    }
}
static int named_class(Parse *s, Node *n) {
    static const char *const cls[]={
        "alnum","alpha","blank","cntrl","digit","graph","lower","print",
        "punct","space","upper","xdigit"
    };
    const Byte *start=s->at+2,*end=start;
    while (*end && *end!=':' && *end!=']') ++end;
    if (*end!=':' || end[1]!=']') { s->err=ECTYPE; return 0; }
    unsigned k=0;
    while (k<sizeof(cls)/sizeof(cls[0]) && !exact(start,(Size)(end-start),cls[k])) ++k;
    if (k==sizeof(cls)/sizeof(cls[0])) { s->err=ECTYPE; return 0; }
    for (unsigned c=0;c<128;++c) {
        int a=alpha(c), d=digit(c), g=c>32&&c<127;
        int selected;
        switch (k) {
        case 0: selected=a||d; break;
        case 1: selected=a; break;
        case 2: selected=c==' '||c=='\t'; break;
        case 3: selected=c<32||c==127; break;
        case 4: selected=d; break;
        case 5: selected=g; break;
        case 6: selected=lower(c); break;
        case 7: selected=c>=32&&c<127; break;
        case 8: selected=g&&!a&&!d; break;
        case 9: selected=space(c); break;
        case 10: selected=upper(c); break;
        default: selected=d||(c>='a'&&c<='f')||(c>='A'&&c<='F'); break;
        }
        if (selected) add(s,n,c);
    }
    s->at=end+2;
    return 1;
}

static int bracket(Parse *s) {
    int k=node(s,BYTESET,0,0);
    if (k<0) return -1;
    Node *n=&s->p->pool[k];
    int negate=*s->at=='^';
    s->at+=negate;
    if (*s->at==']') add(s,n,*s->at++);
    while (*s->at && *s->at!=']') {
        unsigned first=*s->at;
        if (first=='[' && s->at[1]==':') {
            if (!named_class(s,n)) return -1;
            continue;
        }
        if (first=='[' && (s->at[1]=='.' || s->at[1]=='=')) {
            s->err=ECOLLATE; return -1;
        }
        ++s->at;
        unsigned last=first;
        if (*s->at=='-' && s->at[1] && s->at[1]!=']') {
            if (s->at[1]=='[' && (s->at[2]==':'||s->at[2]=='.'||s->at[2]=='=')) {
                s->err=ERANGE; return -1;
            }
            last=s->at[1]; s->at+=2;
        }
        if (first>127 || last>127) { s->err=ILLSEQ; return -1; }
        if (last<first) { s->err=ERANGE; return -1; }
        for (unsigned c=first;c<=last;++c) add(s,n,c);
    }
    if (!*s->at) { s->err=EBRACK; return -1; }
    ++s->at;
    if (negate) {
        for (unsigned i=0;i<sizeof(n->bits);++i) n->bits[i]=(Byte)~n->bits[i];
        if (s->p->flags & RX_NEWLINE) n->bits[10/8] &= (Byte)~(1u<<(10%8));
    }
    return k;
}

static int expression(Parse *, int);
static int element(Parse *s, int depth) {
    unsigned c=*s->at++;
    switch (c) {
    case '[': return bracket(s);
    case '(': {
        if (depth==CAPTURES || s->p->nsub==CAPTURES) { s->err=ESPACE; return -1; }
        int group=++s->p->nsub;
        int n=expression(s, depth+1);
        if (n<0) return -1;
        if (*s->at!=')') { s->err=EPAREN; return -1; }
        ++s->at;
        return node(s,GROUP,n,group);
    }
    case '.': return node(s,DOT,0,0);
    case '^': return node(s,BOL,0,0);
    case '$': return node(s,EOL,0,0);
    case '?': case '*': case '+': case '{': s->err=BADRPT; return -1;
    case '\\':
        c=*s->at;
        if (!c) { s->err=EESCAPE; return -1; }
        ++s->at;
        if (c=='b') return node(s,EDGE,0,0); // Explicit word-edge extension.
        if (digit(c) || alpha(c)) { s->err=NO_SYS; return -1; }
        break;
    default: break;
    }
    if (c>127) { s->err=ILLSEQ; return -1; }
    int k=node(s,BYTESET,0,0);
    if (k>=0) add(s,&s->p->pool[k],c);
    return k;
}
static int count(Parse *s) {
    if (!digit(*s->at)) { s->err=BADBR; return -1; }
    unsigned n=0;
    do {
        n=10*n+(*s->at++-'0');
        if (n>DUP_MAX) { s->err=BADBR; return -1; }
    } while (digit(*s->at));
    return (int)n;
}
static int item(Parse *s, int depth) {
    int k=element(s,depth);
    if (k<0) return -1;
    int lo=0,hi=-1;
    switch (*s->at) {
    case '+': lo=1; ++s->at; break;
    case '?': hi=1; ++s->at; break;
    case '*': ++s->at; break;
    case '{':
        ++s->at;
        lo=count(s);
        if (lo<0) return -1;
        hi=lo;
        if (*s->at==',') {
            ++s->at;
            if (digit(*s->at)) { hi=count(s); if (hi<0) return -1; }
            else hi=-1;
        }
        if (*s->at!='}') { s->err=EBRACE; return -1; }
        ++s->at;
        if (hi>=0 && hi<lo) { s->err=BADBR; return -1; }
        break;
    default: return k;
    }
    int sub=s->p->pool[k].kind;
    if (sub==BOL || sub==EOL || sub==EDGE) { s->err=BADRPT; return -1; }
    int n=node(s,REPEAT,k,0);
    if (n>=0) { s->p->pool[n].lo=lo; s->p->pool[n].hi=hi; }
    return n;
}
static int concat(Parse *s,int depth) {
    int acc=-1;
    while (*s->at && *s->at!=')' && *s->at!='|') {
        int n=item(s,depth);
        if (n<0) return -1;
        acc=acc<0?n:node(s,SEQ,acc,n);
        if (acc<0) return -1;
    }
    return acc<0?node(s,EMPTY,0,0):acc;
}
static int expression(Parse *s,int depth) {
    int acc=concat(s,depth);
    while (acc>=0 && *s->at=='|') {
        ++s->at;
        int n=concat(s,depth);
        if (n<0) return -1;
        acc=node(s,ALT,acc,n);
    }
    return acc;
}

static int emit(Program *p,int kind,int next,int other,int data) {
    if (next<0 || p->count==CODE) return -1;
    int i=p->count++;
    p->code[i]=(Ins){kind,next,other,data};
    return i;
}
static int compile(Program *p,int n,int next) {
    if (next<0) return -1;
    const Node *a=&p->pool[n];
    switch (a->kind) {
    case EMPTY: return next;
    case SEQ: return compile(p,a->a,compile(p,a->b,next));
    case ALT: {
        int left=compile(p,a->a,next),right=compile(p,a->b,next);
        return right<0?-1:emit(p,FORK,left,right,0);
    }
    case GROUP: {
        int end=emit(p,SAVE,next,0,2*a->b-1);
        int body=compile(p,a->a,end);
        return emit(p,SAVE,body,0,2*a->b-2);
    }
    case REPEAT:
        if (a->hi<0) {
            if (p->loops==LOOPS) return -1;
            int l=emit(p,LOOP,next,next,p->loops++);
            if (l<0) return -1;
            int body=compile(p,a->a,l);
            if (body<0) return -1;
            p->code[l].next=body;
            next=l;
        } else {
            for (int i=a->lo;i<a->hi;++i)
                next=emit(p,FORK,compile(p,a->a,next),next,0);
        }
        for (int i=0;i<a->lo;++i) next=compile(p,a->a,next);
        return next;
    default: return emit(p,a->kind,next,0,n);
    }
}

int regcomp(Regex *out,const char *pattern,int flags) {
    if (!out) return INVARG;
    out->magic=0; out->nsub=0; out->end=0; out->program=0;
    if (!pattern) return INVARG;
    if ((flags&~(RX_EXT|RX_ICASE|RX_NOSUB|RX_NEWLINE|RX_LITERAL)) ||
        !(flags&(RX_EXT|RX_LITERAL))) return NO_SYS;
    Program *p=malloc(sizeof(*p));
    if (!p) return ESPACE;
    p->flags=flags; p->nodes=p->count=p->nsub=p->loops=0;
    Parse s={(const Byte *)pattern,p,0};
    int top;
    if (flags&RX_LITERAL) {
        top=node(&s,EMPTY,0,0);
        while(top>=0 && *s.at) {
            unsigned c=*s.at++;
            if (c>127) { s.err=ILLSEQ; top=-1; break; }
            int n=node(&s,BYTESET,0,0);
            if (n<0) { top=-1; break; }
            add(&s,&p->pool[n],c);
            top=node(&s,SEQ,top,n);
        }
    } else {
        top=expression(&s,0);
    }
    if (top>=0 && *s.at) { s.err=EPAREN; top=-1; }
    if (top>=0) {
        int terminal=emit(p,ACCEPT,0,0,0);
        p->begin=compile(p,top,terminal);
        if (p->begin<0) { s.err=ESPACE; top=-1; }
    }
    if (top<0) { free(p); return s.err?s.err:BADPAT; }
    out->magic=MAGIC; out->nsub=(Size)p->nsub; out->program=p;
    return 0;
}

typedef struct { int pc, at, spans[CAPTURES*2], progress[LOOPS]; } Path;
static int better(const Path *a,const Path *b,int groups) {
    if (a->at!=b->at) return a->at>b->at;
    // A participating empty subexpression outranks an absent one.
    for (int i=0;i<groups;++i) {
        int x=a->spans[2*i], y=b->spans[2*i];
        int xn=x<0?-1:a->spans[2*i+1]-x;
        int yn=y<0?-1:b->spans[2*i+1]-y;
        if (xn!=yn) return xn>yn;
        if (x!=y) return x<y;
    }
    return 0;
}

int regexec(const Regex *r,const char *string,Size nmatch,Match *matches,int flags) {
    if (!r || r->magic!=MAGIC || !r->program || !string) return INVARG;
    if (flags & ~(RX_NOTBOL|RX_NOTEOL|RX_STARTEND)) return NO_SYS;
    const Program *p=r->program;
    if (nmatch && !matches && !(p->flags&RX_NOSUB)) return INVARG;
    int lo=0,hi=0;
    const Byte *s=(const Byte *)string;
    if (flags&RX_STARTEND) {
        if (!matches || matches[0].begin<0 || matches[0].end<matches[0].begin)
            return INVARG;
        if (matches[0].end>INPUT_CAP) return ESPACE;
        lo=(int)matches[0].begin; hi=(int)matches[0].end;
    } else {
        while (s[hi]) { if (hi==INPUT_CAP) return ESPACE; ++hi; }
    }

    Path *stack=malloc(PATH_STACK*sizeof(*stack));
    if (!stack) return ESPACE;
    unsigned budget=STEP_CAP;
    int result=NOMATCH;
    for (int start=lo;start<=hi;++start) {
        Path current, best;
        current.pc=p->begin; current.at=start; best.at=-1;
        for (int i=0;i<CAPTURES*2;++i) current.spans[i]=-1;
        for (int i=0;i<LOOPS;++i) current.progress[i]=-1;
        unsigned queued=0;
        for (;;) {
            if (!budget--) { result=ESPACE; goto done; }
            const Ins *op=&p->code[current.pc];
            const int at=current.at;
            current.pc=op->next;
            switch (op->kind) {
            case BYTESET:
                if (at==hi || !(p->pool[op->data].bits[s[at]/8] & (1u<<(s[at]%8)))) goto exhausted;
                ++current.at; break;
            case DOT:
                if (at==hi || ((p->flags&RX_NEWLINE) && s[at]=='\n')) goto exhausted;
                ++current.at; break;
            case BOL:
                if (!(at==lo && !(flags&RX_NOTBOL)) &&
                    !(at>lo && (p->flags&RX_NEWLINE) && s[at-1]=='\n')) goto exhausted;
                break;
            case EOL:
                if (!(at==hi && !(flags&RX_NOTEOL)) &&
                    !(at<hi && (p->flags&RX_NEWLINE) && s[at]=='\n')) goto exhausted;
                break;
            case EDGE:
                if ((at>lo && word(s[at-1])) == (at<hi && word(s[at]))) goto exhausted;
                break;
            case SAVE:
                current.spans[op->data]=at;
                break;
            case FORK:
                if (queued==PATH_STACK) { result=ESPACE; goto done; }
                stack[queued]=current; stack[queued++].pc=op->other;
                break;
            case LOOP:
                if (current.progress[op->data]!=at) {
                    if (queued==PATH_STACK) { result=ESPACE; goto done; }
                    current.progress[op->data]=at;
                    stack[queued++]=current;
                }
                current.pc=op->other;
                break;
            case ACCEPT:
                if (p->flags&RX_NOSUB) { result=0; goto done; }
                if (best.at<0 || better(&current,&best,p->nsub)) best=current;
                goto exhausted;
            default: result=BADPAT; goto done;
            }
            continue;
exhausted:
            if (!queued) break;
            current=stack[--queued];
        }
        if (best.at<0) continue;
        if (nmatch && matches) {
            matches[0]=(Match){start,best.at};
            for (Size i=1;i<nmatch;++i) {
                Size index=2*(i-1);
                matches[i]=i<=(Size)p->nsub ? (Match){best.spans[index],best.spans[index+1]} : (Match){-1,-1};
            }
        }
        result=0;
        break;
    }
done:
    free(stack);
    return result;
}

void regfree(Regex *r) {
    if (!r || r->magic!=MAGIC) return;
    free(r->program);
    r->magic=0; r->nsub=0; r->end=0; r->program=0;
}

Size regerror(int error,const Regex *r,char *out,Size capacity) {
    (void)r;
    const char *message;
    switch (error) {
    case 0: message="No regular expression error"; break;
    case NO_SYS: message="Regular expression feature not supported"; break;
    case NOMATCH: message="No regular expression match"; break;
    case BADPAT: message="Invalid regular expression"; break;
    case ECOLLATE: message="Collation expressions are not supported"; break;
    case ECTYPE: message="Unrecognized character class"; break;
    case EESCAPE: message="Trailing backslash in pattern"; break;
    case EBRACK: message="Unterminated bracket expression"; break;
    case EPAREN: message="Unbalanced parentheses"; break;
    case EBRACE: message="Unbalanced repetition braces"; break;
    case BADBR: message="Invalid repetition bounds"; break;
    case ERANGE: message="Invalid range in bracket expression"; break;
    case ESPACE: message="Regular expression memory or work limit reached"; break;
    case BADRPT: message="Invalid repetition operand"; break;
    case INVARG: message="Invalid argument to regular expression operation"; break;
    case ILLSEQ: message="Character outside the C locale encoding"; break;
    default: message="Unknown regular expression error"; break;
    }
    Size n=0;
    while (message[n]) {
        if (out && capacity && n<capacity-1) out[n]=message[n];
        ++n;
    }
    if (out && capacity) out[n<capacity?n:capacity-1]=0;
    return n+1;
}
