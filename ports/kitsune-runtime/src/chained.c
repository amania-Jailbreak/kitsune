// SPDX-License-Identifier: MIT OR Apache-2.0
// The public ABI facts for this parser are recorded in spec/chains.json.
#include "chained.h"
typedef ChainWord U;
typedef ChainSigned S;
typedef ChainByte B;

enum { MAX_PAGE = 16384, LIMIT = 1048576 };
typedef struct {
    const ChainInput *in;
    ChainFix *fixes;
    unsigned used, capacity, count, record_size;
    U imports, symbols;
} Plan;

static int fits(U length, U offset, U width) {
    return offset <= length && width <= length-offset;
}
static U get(const B *at, unsigned n) {
    U v=0;
    for (unsigned i=0; i<n; ++i) v |= (U)at[i] << (i*8);
    return v;
}
static U field(U v, unsigned off, unsigned width) {
    return (v >> off) & (((U)1 << width)-1);
}
static S signed_field(U v, unsigned bits) {
    const U top=(U)1<<(bits-1);
    return (S)((v^top)-top);
}
static int sum_signed(S a, S b, S *out) {
    return !__builtin_add_overflow(a,b,out);
}
static int mapped(const ChainInput *in, U offset) {
    for (unsigned i=0; i<in->segment_count; ++i) {
        const ChainSegment *s = &in->segments[i];
        if (s->prot && offset>=s->offset && fits(s->size,offset-s->offset,1)) return 1;
    }
    return 0;
}
static U resolve(const Plan *p, U idx, S add) {
    if (idx>=p->count) return 0;
    const B *entry=p->in->blob+p->imports+idx*p->record_size;
    U name, lib;
    S external=0, combined;
    if (p->record_size==16) {
        U op=get(entry,8);
        if (field(op,16,16)) return 0; // weak or reserved
        lib=field(op,0,16);
        name=op>>32;
        external=(S)get(entry+8,8);
    } else {
        U op=get(entry,4);
        if (op&256) return 0; // weak
        lib=op&255;
        name=op>>9;
        if (p->record_size==8) external=signed_field(get(entry+4,4),32);
    }
    if (!lib || lib>p->in->libraries || !sum_signed(add,external,&combined)
        || !fits(p->in->length-p->symbols,name,1)) return 0;
    const B *symbol=p->in->blob+p->symbols+name;
    U available=p->in->length-p->symbols-name;
    if (available>256) available=256;
    for (U n=0; n<available; ++n)
        if (!symbol[n]) return n ? p->in->resolve(p->in->opaque,(unsigned)lib,symbol,n,combined) : 0;
    return 0;
}
static int chain(Plan *p, const ChainSegment *s, U page, U size, U start, U format) {
    const ChainInput *in=p->in;
    const int arm=(format==9 || format==12);
    const U stride=arm ? 8 : 4;
    U at=start;
    for (;;) {
        if (p->used==p->capacity || at%stride || !fits(size,at,8)
            || !fits(s->file_size,page+at,8) || !fits(s->size,page+at,8))
            return CHAIN_INVALID;
        U offset=s->offset+page+at;
        U raw=get(in->base+offset,8), next=field(raw,51,arm?11:12);
        const int authenticated=arm && (raw>>63);
        const unsigned key=(unsigned)field(raw,49,2);
        if (authenticated && (!in->sign || !(in->key_mask & (1U<<key)))) return CHAIN_AUTH;
        U value;
        if ((raw>>(arm?62:63))&1) {
            unsigned ordinal_bits=arm ? (format==12 ? 24:16) : 24;
            if (arm ? field(raw,ordinal_bits,32-ordinal_bits) : field(raw,32,19))
                return CHAIN_INVALID;
            S add=authenticated ? 0
                : arm ? signed_field(field(raw,32,19),19) : (S)field(raw,24,8);
            value=resolve(p,field(raw,0,ordinal_bits),add);
            if (!value) return CHAIN_INVALID;
        } else {
            U target;
            if (authenticated) {
                target=field(raw,0,32);
            } else {
                unsigned bits=arm?43:36;
                if (field(raw,bits,8) || (!arm && field(raw,44,7))) return CHAIN_INVALID;
                target=field(raw,0,bits);
                if (format==2) {
                    if (target<in->preferred_base) return CHAIN_INVALID;
                    target-=in->preferred_base;
                }
            }
            if (!mapped(in,target)) return CHAIN_INVALID;
            value=(U)in->base+target;
        }
        if (authenticated) {
            const U diversity=field(raw,32,16);
            const U slot=(U)(in->base+offset);
            const U modifier=field(raw,48,1)
                ? (slot & 0x0000ffffffffffffUL) | (diversity<<48)
                : diversity;
            U signed_pointer;
            if (!in->sign(value,modifier,key,&signed_pointer))
                return CHAIN_AUTH;
            value=signed_pointer;
        }
        p->fixes[p->used++]=(ChainFix){offset,value};
        if (!next) return CHAIN_OK;
        at+=next*stride;
    }
}
static int segment(Plan *p, unsigned index, U rec, U available) {
    const B *blob=p->in->blob;
    if (!fits(available,rec,22)) return CHAIN_INVALID;
    const B *r=blob+rec;
    U size=get(r,4), page_size=get(r+4,2), format=get(r+6,2), pages=get(r+20,2);
    const ChainSegment *s=&p->in->segments[index];
    if (!fits(available,rec,size) || size<22 || (size-22)%2 || pages>(size-22)/2
        || (page_size!=4096 && page_size!=MAX_PAGE) || pages>LIMIT/page_size
        || (format!=2 && format!=6 && format!=9 && format!=12)
        || get(r+8,8)!=s->offset || get(r+16,4)
        || (s->prot&7)!=3 || !s->size || !s->file_size || s->file_size>s->size
        || s->offset>~(U)0-s->size || s->size>~(U)0-(page_size-1)
        || pages>(s->size+page_size-1)/page_size)
        return CHAIN_INVALID;
    U entries=(size-22)/2;
    for (U i=0; i<pages; ++i) {
        U val=get(r+22+i*2,2);
        if (val==0xffff) continue;
        if (val&0x8000) {
            U slot=val&0x7fff;
            if (slot<pages) return CHAIN_INVALID;
            for (;;) {
                if (slot>=entries) return CHAIN_INVALID;
                U next=get(r+22+slot++*2,2);
                int outcome=chain(p,s,i*page_size,page_size,next&0x7fff,format);
                if (outcome!=CHAIN_OK) return outcome;
                if (next&0x8000) break;
            }
        } else {
            int outcome=chain(p,s,i*page_size,page_size,val,format);
            if (outcome!=CHAIN_OK) return outcome;
        }
    }
    return CHAIN_OK;
}

// Sorting after traversal keeps the original pointer words intact (including
// overlapping claims) and avoids quadratic duplicate scans. Iterative max
// heap, O(N log N), with no additional storage proportional to image size.
static void sift_down(ChainFix *a, unsigned root, unsigned count) {
    while (root<count/2) {
        unsigned child=root*2+1;
        if (child+1<count && a[child].offset<a[child+1].offset) ++child;
        if (a[root].offset>=a[child].offset) return;
        ChainFix temp=a[root];
        a[root]=a[child];
        a[child]=temp;
        root=child;
    }
}

static void sort_fixes(ChainFix *a, unsigned count) {
    for (unsigned i=count/2;i>0;--i) sift_down(a,i-1,count);
    for (unsigned i=count;i>1;--i) {
        ChainFix temp=a[0];
        a[0]=a[i-1];
        a[i-1]=temp;
        sift_down(a,0,i-1);
    }
}

int chain_apply(const ChainInput *input, ChainFix *workspace, unsigned capacity) {
    if (!workspace || !capacity || capacity>CHAIN_MAX_FIXUPS) return CHAIN_RESOURCE;
    if (input->length<28 || input->length>LIMIT || input->segment_count>12)
        return CHAIN_INVALID;
    const B *blob=input->blob;
    U starts=get(blob+4,4), imports=get(blob+8,4), symbols=get(blob+12,4),
      count=get(blob+16,4), format=get(blob+20,4);
    unsigned record=format==1?4:format==2?8:format==3?16:0;
    if (get(blob,4) || get(blob+24,4) || starts<28 || starts>imports || imports>symbols
        || symbols>input->length || !record || count>CHAIN_MAX_IMPORTS
        || !fits(symbols,imports,count*record) || !fits(imports,starts,4))
        return CHAIN_INVALID;
    U n=get(blob+starts,4), table=starts+4;
    if (n!=input->segment_count || !fits(imports,table,n*4)) return CHAIN_INVALID;
    Plan p={
        .in=input,.fixes=workspace,.capacity=capacity,
        .count=(unsigned)count,.record_size=record,.imports=imports,.symbols=symbols
    };
    for (unsigned i=0; i<n; ++i) {
        U offset=get(blob+table+i*4,4);
        if (!offset) continue;
        if (offset<4+n*4) return CHAIN_INVALID;
        int result=segment(&p,i,starts+offset,imports);
        if (result!=CHAIN_OK) return result;
    }
    if (!p.used) return CHAIN_INVALID;
    sort_fixes(p.fixes,p.used);
    for (unsigned i=1;i<p.used;++i)
        if (p.fixes[i].offset-p.fixes[i-1].offset<8) return CHAIN_INVALID;
    // Byte stores also serve 64-bit slots that are only four-byte aligned.
    for (unsigned i=0; i<p.used; ++i)
        for (unsigned j=0; j<8; ++j)
            input->base[p.fixes[i].offset+j]=(B)(p.fixes[i].value>>(j*8));
    return CHAIN_OK;
}
