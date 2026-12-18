// SPDX-License-Identifier: MIT OR Apache-2.0
// An intentionally small, fail-closed loader for the SDK-free hello fixture.
#include "abi.h"
#ifdef KITSUNE_CHAINS
#include "chained.h"
#endif
typedef unsigned char byte;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

enum {
    MH_MAGIC64 = 0xfeedfacfU, CPU_ARM64 = 0x0100000c,
    MAIN = 2, DYLIB = 6, SEGMENT = 0x19, SYMTAB = 2,
    LOAD_DYLIB = 0xc, DYLD_INFO = 0x80000022U, ENTRY = 0x80000028U,
    WEAK_DYLIB = 0x80000018U, REEXPORT_DYLIB = 0x8000001fU,
    LAZY_DYLIB = 0x20, UPWARD_DYLIB = 0x80000023U,
    CHAINED = 0x80000034U, R = 1, W = 2, X = 4, PRIVATE_MAP = 2, ANON_MAP = 0x1000,
    SYS_EXIT = 1, SYS_WRITE = 4, SYS_OPEN = 5, SYS_CLOSE = 6,
    SYS_MUNMAP = 73, SYS_MMAP = 197, SYS_SEEK = 199, SEEK_END = 2,
    PAGE = 16384, MAX_VECTOR = 16, MAX_LIBS = 4, MAX_COMMANDS = 128, MAX_SEGMENTS = 12, MAX_LIBRARY = 1048576,
};

typedef struct { const byte *at; u64 len; } Span;
typedef struct { u64 vm, mem, off, len; u32 prot; } Segment;
typedef struct {
    Segment seg[MAX_SEGMENTS];
    unsigned count, libs;
    Span paths[MAX_LIBS];
    u64 entry, text_vm, symoff, nsyms, stroff, strsize, bindoff, bindsize;
    u64 chainoff, chainsize;
} Image;

extern i64 ksys(u64, u64, u64, u64, u64, u64, u64);

// Some compiler versions lower fixed-size initializers to memset at -O2.
void *memset(void *to, int value, u64 len) {
    volatile byte *p = to;
    while (len--) *p++ = (byte)value;
    return to;
}

void bzero(void *to, u64 len) { (void)memset(to, 0, len); }

static i64 sc(u64 n, u64 a, u64 b, u64 c) {
    return ksys(a,b,c,0,0,0,n);
}

__attribute__((noreturn))
static void stop(u64 status, const char *reason, u64 len) {
    (void)sc(SYS_WRITE, 2, (u64)reason, len);
    (void)sc(SYS_EXIT, status, 0, 0);
    for (;;) {}
}
#define STOP(code, message) stop(code, "kitsune bootstrap: " message "\n", sizeof("kitsune bootstrap: " message "\n") - 1)

static int fits(u64 size, u64 off, u64 len) {
    return off <= size && len <= size - off;
}
static u32 word(const byte *p) {
    return (u32)p[0] | (u32)p[1]<<8 | (u32)p[2]<<16 | (u32)p[3]<<24;
}
static u64 wide(const byte *p) {
    return word(p) | (u64)word(p+4)<<32;
}
static Span string_at(Span s, u64 off) {
    if (off >= s.len) return (Span){0};
    for (u64 i=off; i<s.len; i++)
        if (!s.at[i]) return (Span){s.at+off, i-off};
    return (Span){0};
}
static int same(Span a, Span b) {
    if (!a.at || !b.at || a.len != b.len) return 0;
    for (u64 i=0; i<a.len; i++) if (a.at[i] != b.at[i]) return 0;
    return 1;
}
static int parse(Span bytes, u32 type, Image *m) {
    if (bytes.len < 32 || word(bytes.at) != MH_MAGIC64 ||
        word(bytes.at+4) != CPU_ARM64 || word(bytes.at+12) != type) return 0;
    u32 nc=word(bytes.at+16), sz=word(bytes.at+20);
    if (nc > MAX_COMMANDS || !fits(bytes.len,32,sz)) return 0;
    Span cmds={bytes.at+32,sz};
    u64 off=0;
    for (u32 i=0; i<nc; i++) {
        if (!fits(sz,off,8)) return 0;
        const byte *p=cmds.at+off;
        u32 tag=word(p), len=word(p+4);
        if (len < 8 || len%8 || !fits(sz,off,len)) return 0;
        if (tag==SEGMENT) {
            if (len<72 || m->count==MAX_SEGMENTS) return 0;
            Segment s={wide(p+24),wide(p+32),wide(p+40),wide(p+48),word(p+60)};
            if (s.len > s.mem || s.vm+s.mem < s.vm || s.off+s.len < s.off ||
                (type == DYLIB && !fits(bytes.len,s.off,s.len))) return 0;
            if (!s.off && s.len >= 32 && (s.prot & X)) m->text_vm=s.vm;
            m->seg[m->count++]=s;
        } else if (tag==ENTRY) {
            if (len<24 || m->entry) return 0;
            m->entry=wide(p+8);
        } else if (tag==LOAD_DYLIB) {
            if (len<24 || m->libs == MAX_LIBS || word(p+8)<24) return 0;
            Span path=string_at((Span){p,len},word(p+8));
            if (!path.len || path.len>255 || path.at[0]!='/') return 0;
            m->paths[m->libs++]=path;
        } else if (tag==WEAK_DYLIB || tag==REEXPORT_DYLIB
                   || tag==LAZY_DYLIB || tag==UPWARD_DYLIB) {
            // These commands participate in ordinal numbering. Ignoring one
            // would bind a later ordinal against the wrong installed image.
            return 0;
        } else if (tag==SYMTAB) {
            if (len<24 || m->nsyms) return 0;
            m->symoff=word(p+8); m->nsyms=word(p+12);
            m->stroff=word(p+16); m->strsize=word(p+20);
        } else if (tag==DYLD_INFO) {
            if (len<48 || m->bindsize || word(p+12) || word(p+28) || word(p+36)) return 0;
            m->bindoff=word(p+16); m->bindsize=word(p+20);
        } else if (tag==CHAINED) {
#ifdef KITSUNE_CHAINS
            if (len!=16 || m->chainsize || type!=MAIN) return 0;
            m->chainoff=word(p+8); m->chainsize=word(p+12);
            if (!m->chainsize) return 0;
#else
            return 0;
#endif
        }
        off+=len;
    }
    return off==sz && m->count!=0;
}

// Translate an on-disk range in a segment the kernel already mapped.
static const byte *in_main(const byte *base, const Image *m, u64 off, u64 size, u32 prot) {
    for (unsigned i=0; i<m->count; i++) {
        const Segment *s=&m->seg[i];
        if ((s->prot&prot)==prot && s->vm>=m->text_vm && off>=s->off
            && fits(s->len,off-s->off,size))
            return base+(s->vm-m->text_vm)+(off-s->off);
    }
    return 0;
}

// This fixture library is PIC and has just one executable segment. Resolve its
// globally visible defined symbols from its unstripped Mach-O symbol table.
static u64 exported(Span file, const Image *d, const Segment *text, u64 rx, Span symbol) {
    if (!d->nsyms || !fits(file.len,d->symoff,d->nsyms*16)
        || !fits(file.len,d->stroff,d->strsize)) return 0;
    Span strings={file.at+d->stroff,d->strsize};
    for (u64 i=0; i<d->nsyms; i++) {
        const byte *n=file.at+d->symoff+i*16;
        if (n[4]!=0x0f || !n[5] || !same(symbol,string_at(strings,word(n)))) continue;
        u64 value=wide(n+8);
        if (value >= text->vm && value%4==0 && fits(text->len,value-text->vm,4))
            return rx+(value-text->vm);
    }
    return 0;
}

static int uleb(Span s, u64 *cursor, u64 *out) {
    *out=0;
    for (unsigned shift=0; shift<64 && *cursor<s.len; shift+=7) {
        byte b=s.at[(*cursor)++];
        if (shift==63 && b>1) return 0;
        *out|=(u64)(b&127)<<shift;
        if (!(b&128)) return 1;
    }
    return 0;
}
static int add(u64 *number, u64 inc) {
    if (*number+inc < *number) return 0;
    *number+=inc;
    return 1;
}

static int bind(const byte *base, const Image *m, Span file, const Image *d,
                const Segment *text, u64 rx) {
    const byte *stream=in_main(base,m,m->bindoff,m->bindsize,R);
    if (!stream || !m->bindsize || m->bindsize>PAGE) return 0;
    Span s={stream,m->bindsize}, symbol={0};
    unsigned ordinal=0, segment=MAX_SEGMENTS, kind=1, applied=0;
    u64 offset=0, cursor=0;
    while (cursor<s.len) {
        byte code=s.at[cursor++], op=code&0xf0, imm=code&15;
        u64 skip=0;
        switch (op) {
            case 0x00: return code==0 && applied!=0;
            case 0x10: ordinal=imm; break;
            case 0x40:
                if (imm || !(symbol=string_at(s,cursor)).len) return 0;
                cursor+=symbol.len+1; break;
            case 0x50: kind=imm; break;
            case 0x60:
                if (cursor==s.len || s.at[cursor++]!=0) return 0;
                break;
            case 0x70:
                segment=imm;
                if (!uleb(s,&cursor,&offset)) return 0;
                break;
            case 0x80:
                if (!uleb(s,&cursor,&skip) || !add(&offset,skip)) return 0;
                break;
            case 0x90: case 0xa0: case 0xb0: {
                if (op==0xa0 && !uleb(s,&cursor,&skip)) return 0;
                if (op==0xb0) skip=(u64)imm*8;
                if (ordinal!=1 || kind!=1 || !symbol.len || segment>=m->count || offset%8)
                    return 0;
                const Segment *seg=&m->seg[segment];
                if (!(seg->prot&W) || seg->vm<m->text_vm || !fits(seg->mem,offset,8))
                    return 0;
                u64 target=exported(file,d,text,rx,symbol);
                if (!target || !add(&skip,8)) return 0;
                u64 *slot=(u64 *)(base+(seg->vm-m->text_vm)+offset);
                *slot=target;
                if (!add(&offset,skip)) return 0;
                applied++;
                break;
            }
            default: return 0;
        }
    }
    // The stream may fill its segment exactly, but an explicit terminator is required.
    return 0;
}

typedef struct {
    Span file;
    Image image;
    const Segment *text;
} Library;

static void load_library(Span path, Library *out) {
    i64 fd=sc(SYS_OPEN,(u64)path.at,0,0);
    if (fd<0) STOP(71,"dependency unavailable");
    i64 len=sc(SYS_SEEK,(u64)fd,0,SEEK_END);
    if (len<32 || len>MAX_LIBRARY) STOP(72,"unsupported library size");
    i64 file_addr=ksys(0,(u64)len,R,PRIVATE_MAP,(u64)fd,0,SYS_MMAP);
    if (file_addr<0) STOP(73,"cannot read dependency");
    Span file={(const byte *)file_addr,(u64)len};
    Image *d=&out->image;
    if (!parse(file,DYLIB,d) || d->libs || d->bindsize || d->chainsize) STOP(72,"unsupported library");
    // This profile accepts PIC segments with identical file/VM offsets.
    // Map the library once, then give text RX and data RW without ever using W+X.
    const Segment *text=0;
    u64 previous_end=0;
    for (unsigned i=0; i<d->count; i++) {
        const Segment *segment=&d->seg[i];
        if (segment->vm!=segment->off || segment->off<previous_end ||
            segment->prot & ~(R|W|X) || !(segment->prot&R) ||
            (segment->prot&(W|X))==(W|X) || segment->mem!=segment->len ||
            !segment->len)
            STOP(72,"unsupported library segment");
        previous_end=segment->off+segment->len;
        if (segment->prot & (W|X)) {
            if (segment->off%PAGE || segment->len%PAGE)
                STOP(72,"unaligned library protection");
            if (sc(RT_SYS_MPROTECT,(u64)file_addr+segment->off,segment->len,segment->prot)<0)
                STOP(73,"cannot protect dependency segment");
        }
        if (segment->prot&X) {
            if (text || segment->off) STOP(72,"unsupported executable segment");
            text=segment;
        }
    }
    if (!text) STOP(72,"missing library code");
    if (sc(SYS_CLOSE,(u64)fd,0,0)<0) STOP(73,"cannot close dependency");
    out->file=file;
    out->text=text;
}

#ifdef KITSUNE_CHAINS
static u64 chain_export(void *libraries, unsigned ordinal, const byte *name, u64 len, i64 addend) {
    const Library *lib=(const Library *)libraries + ordinal-1;
    u64 rx=(u64)lib->file.at;
    u64 v=exported(lib->file,&lib->image,lib->text,rx,(Span){name,len});
    u64 to;
    if (!v) return 0;
    if (addend<0) {
        u64 magnitude=0-(u64)addend;
        if (v<magnitude) return 0;
        to=v-magnitude;
    } else if (__builtin_add_overflow(v,(u64)addend,&to)) {
        return 0;
    }
    return to>=rx && fits(lib->text->len,to-rx,1) ? to : 0;
}

extern int chain_sign_native(u64, u64, unsigned, u64 *);

static unsigned native_pac_mask(char **apple) {
    static const char key[]="kitsune_pauth";
    unsigned mask=0, seen=0;
    for (unsigned i=0; i<MAX_VECTOR && apple[i]; ++i) {
        unsigned j=0;
        while (key[j] && apple[i][j]==key[j]) ++j;
        if (key[j]) continue;
        if (seen++ || apple[i][j]!='=' || apple[i][j+1]!='0' || apple[i][j+2]!='x')
            return 0;
        unsigned nibble=(byte)apple[i][j+3];
        if (nibble>='0' && nibble<='9') mask=nibble-'0';
        else if (nibble>='a' && nibble<='f') mask=nibble-'a'+10;
        else return 0;
        if (apple[i][j+4]) return 0;
    }
    return mask;
}

static int bind_chains(const byte *base, const Image *m, Library *libraries, char **apple) {
    const byte *blob=in_main(base,m,m->chainoff,m->chainsize,R);
    if (!blob) return CHAIN_INVALID;
    ChainSegment segments[MAX_SEGMENTS]={0};
    for (unsigned i=0;i<m->count;++i) {
        const Segment *s=&m->seg[i];
        if (!s->prot) continue;
        if (s->vm<m->text_vm || s->vm-m->text_vm>67108864
            || s->mem>67108864 || s->prot&~7U || (s->prot&(W|X))==(W|X))
            return CHAIN_INVALID;
        segments[i]=(ChainSegment){s->vm-m->text_vm,s->len,s->mem,s->prot};
    }
    ChainInput chain={
        .blob=blob,.length=m->chainsize,.base=(byte *)base,.preferred_base=m->text_vm,
        .segments=segments,.segment_count=m->count,.libraries=m->libs,
        .opaque=libraries,.resolve=chain_export,.sign=chain_sign_native,
        .key_mask=native_pac_mask(apple)
    };
    const u64 scratch_size=CHAIN_MAX_FIXUPS*sizeof(ChainFix);
    i64 scratch=ksys(0,scratch_size,R|W,PRIVATE_MAP|ANON_MAP,(u64)-1,0,SYS_MMAP);
    if (scratch<=0) return CHAIN_RESOURCE;
    int result=chain_apply(&chain,(ChainFix *)(u64)scratch,CHAIN_MAX_FIXUPS);
    if (sc(SYS_MUNMAP,(u64)scratch,scratch_size,0)<0) return CHAIN_RESOURCE;
    return result;
}
#endif

__attribute__((noreturn))
void bootstrap(const byte *base, unsigned argc, char **argv) {
    // The Kitsune launch ABI stores 32-bit argc in the word after the
    // Mach header, followed by contiguous NUL-terminated pointer vectors.
    if (argc > MAX_VECTOR || argv[argc])
        STOP(70,"invalid startup arguments");
    for (unsigned i=0; i<argc; i++)
        if (!argv[i]) STOP(70,"invalid argument vector");
    char **envp = argv + argc + 1;
    unsigned envc = 0;
    while (envc < MAX_VECTOR && envp[envc]) envc++;
    if (envp[envc]) STOP(70,"invalid environment vector");
    char **apple = envp + envc + 1;
    Image m={0};
    if (!parse((Span){base,PAGE},MAIN,&m) || !m.entry)
        STOP(70,"unsupported main image");
    const byte *entry=in_main(base,&m,m.entry,4,R|X);
    if (!entry) STOP(70,"missing main entry");
    Library libraries[MAX_LIBS]={0};
    if (!m.chainsize && m.libs!=1) STOP(70,"unsupported classic dependency count");
    if (m.chainsize && m.bindsize) STOP(70,"ambiguous fixup mechanism");
    for (unsigned i=0;i<m.libs;++i) load_library(m.paths[i],&libraries[i]);
#ifdef KITSUNE_CHAINS
    if (m.chainsize) {
        int result=bind_chains(base,&m,libraries,apple);
        if (result==CHAIN_AUTH) STOP(76,"authenticated chained pointer requires native PAC");
        if (result==CHAIN_RESOURCE) STOP(77,"chained workspace unavailable");
        if (result!=CHAIN_OK) STOP(74,"invalid chained fixup or unresolved import");
        const char marker[]="kitsune bootstrap: chained bindings committed\n";
        (void)sc(SYS_WRITE,1,(u64)marker,sizeof(marker)-1);
    } else
#endif
    if (!bind(base,&m,libraries[0].file,&libraries[0].image,libraries[0].text,
              (u64)libraries[0].file.at)) STOP(74,"unsupported or unresolved imports");
    ((void (*)(int, char **, char **, char **))entry)((int)argc, argv, envp, apple);
    STOP(75,"main returned without exit");
}
