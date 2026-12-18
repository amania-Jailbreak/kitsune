// SPDX-License-Identifier: MIT OR Apache-2.0
/* Part of the original bootstrap loader. See spec/tlv-single.md. */
enum { TLV_LIMIT=64, TLV_DESC_BYTES=24 };
typedef struct {
    u64 owner, descriptors, count, storage;
    u64 offsets[TLV_LIMIT];
} TlvRuntime;
/* This pointer lives in the private loader's per-exec mapping. Metadata
 * becomes read-only before publication; the template copy stays RW/NX. */
static const TlvRuntime *tlv_runtime;
extern void kitsune_tlv_entry(void);

static u64 tlv_context(void) {
    static const char name[]="kern.kitsune.tlv_context.v1";
    u64 value=0, size=sizeof(value);
    if (ksys((u64)name,sizeof(name)-1,(u64)&value,(u64)&size,0,0,274) || size!=sizeof(value))
        return 0;
    return value;
}

u64 kitsune_tlv_address(u64 desc) {
    const TlvRuntime *r=tlv_runtime;
    if (!r || !r->owner || tlv_context()!=r->owner || desc<r->descriptors)
        STOP(79,"TLV requires the original single execution context");
    u64 rel=desc-r->descriptors;
    if (rel%TLV_DESC_BYTES || rel/TLV_DESC_BYTES>=r->count)
        STOP(79,"invalid TLV descriptor");
    return r->storage+r->offsets[rel/TLV_DESC_BYTES];
}

static int tlv_section(Image *m, const Segment *s, const byte *p) {
    u32 type=word(p+64)&255;
    if (type<17 || type>21) return 1;
    if (type>19 || s->linkedit || s->prot!=(R|W)) return 0;
    TlvSection *t=&m->tlv[type-17];
    u64 va=wide(p+32), size=wide(p+40), off=word(p+48), alignment=word(p+52);
    if (t->size || !size || size>PAGE || alignment>14 || va&((1UL<<alignment)-1)
        || va<s->vm || !fits(s->mem,va-s->vm,size)) return 0;
    if (type==18) {
        if (off) return 0;
    } else if (!fits(s->len,va-s->vm,size) || off!=s->off+(va-s->vm)) return 0;
    *t=(TlvSection){va,size,1UL<<alignment};
    return 1;
}

static int tlv_layout(const Image *m, u64 *origin, u64 *length, u64 *alignment) {
    const TlvSection *data=&m->tlv[0], *bss=&m->tlv[1], *desc=&m->tlv[2];
    if (!desc->size || desc->size%TLV_DESC_BYTES || desc->size/TLV_DESC_BYTES>TLV_LIMIT
        || (!data->size && !bss->size) || m->chainsize
        || (data->size && bss->size && data->vm+data->size>bss->vm))
        return 0;
    *origin=data->size?data->vm:bss->vm;
    *length=(bss->size?bss->vm+bss->size:data->vm+data->size)-*origin;
    *alignment=data->align>bss->align?data->align:bss->align;
    if (*length>PAGE) return 0;
    return desc->vm+desc->size<=*origin || desc->vm>=*origin+*length;
}

static int tlv_bind_destination(const Image *m, unsigned num, u64 off, u64 *index) {
    if (num>=m->count || !m->tlv[2].size) return 0;
    const Segment *s=&m->seg[num];
    if (!fits(s->len,off,8)) return 0;
    const TlvSection *t=&m->tlv[2];
    u64 site=s->vm+off;
    if (site<t->vm) return 0;
    u64 rel=site-t->vm;
    if (rel%TLV_DESC_BYTES || rel>=t->size) return 0;
    *index=rel/TLV_DESC_BYTES;
    return 1;
}

static int tlv_overlap(const Image *m, u64 site) {
    for (unsigned i=0;i<3;i++) {
        const TlvSection *t=&m->tlv[i];
        if (t->size && site<t->vm+t->size && t->vm<site+8) return 1;
    }
    return 0;
}

static void install_tlv(const byte *base,const Image *m,u64 bound) {
    const TlvSection *desc=&m->tlv[2];
    if (!desc->size) {
        if (m->tlv[0].size || m->tlv[1].size || bound)
            STOP(79,"incomplete TLV layout");
        return;
    }
    u64 origin,length,alignment;
    if (!tlv_layout(m,&origin,&length,&alignment) || origin<m->text_vm || desc->vm<m->text_vm)
        STOP(79,"unsupported TLV layout");
    u64 count=desc->size/TLV_DESC_BYTES;
    if (bound!=(count==64?~0UL:((1UL<<count)-1))) STOP(79,"incomplete TLV binds");
    u64 owner=tlv_context();
    if (!owner) STOP(79,"TLV requires a single execution context");
    i64 metadata=ksys(0,PAGE,R|W,PRIVATE_MAP|ANON_MAP,(u64)-1,0,SYS_MMAP);
    i64 storage=ksys(0,2*PAGE,R|W,PRIVATE_MAP|ANON_MAP,(u64)-1,0,SYS_MMAP);
    if (metadata<=0 || storage<=0) STOP(79,"TLV storage unavailable");
    byte *block=(byte *)((u64)storage+(origin&(alignment-1)));
    TlvRuntime *r=(TlvRuntime *)(u64)metadata;
    byte *descs=(byte *)base+(desc->vm-m->text_vm);
    *r=(TlvRuntime){.owner=owner,.descriptors=(u64)descs,.count=count,.storage=(u64)block};
    for (u64 i=0;i<count;i++) {
        const byte *d=descs+i*TLV_DESC_BYTES;
        u64 off=wide(d+16), address=origin+off;
        if (wide(d) || wide(d+8) || off>=length) STOP(79,"invalid TLV descriptor fields");
        if (!(m->tlv[0].size && address>=m->tlv[0].vm
             && address-m->tlv[0].vm<m->tlv[0].size)
            && !(m->tlv[1].size && address>=m->tlv[1].vm
             && address-m->tlv[1].vm<m->tlv[1].size))
            STOP(79,"invalid TLV descriptor offset");
        r->offsets[i]=off;
    }
    if (m->tlv[0].size) {
        const byte *initial=base+(m->tlv[0].vm-m->text_vm);
        for (u64 i=0;i<m->tlv[0].size;i++) block[i]=initial[i];
    }
    if (sc(RT_SYS_MPROTECT,(u64)r,PAGE,R)<0) STOP(79,"cannot protect TLV metadata");
    tlv_runtime=r;
    /* Verified descriptors can be 4-byte aligned in actual upstream images;
     * byte stores avoid misaligned C u64 access. No thread can observe partial
     * publication before main in this single-context profile. */
    u64 fn=(u64)kitsune_tlv_entry;
    for (u64 i=0;i<count;i++)
        for (unsigned j=0;j<8;j++) descs[i*TLV_DESC_BYTES+j]=(byte)(fn>>(8*j));
}
