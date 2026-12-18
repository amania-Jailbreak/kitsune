/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original single-threaded arena heap for Kitsune. Small allocations reuse
 * shared mappings; this implementation does not expose malloc zones. */
#include "abi.h"
typedef unsigned long size;
typedef long word;
typedef unsigned char byte;
extern int *__error(void);

#ifdef KITSUNE_HEAP_HOST
extern void *kitsune_heap_map(size);
extern int kitsune_heap_unmap(void *,size);
#else
static word heap_syscall(size n,size a,size b,size c,size d,size e,size f) {
    register size x0 __asm__("x0")=a, x1 __asm__("x1")=b, x2 __asm__("x2")=c;
    register size x3 __asm__("x3")=d, x4 __asm__("x4")=e, x5 __asm__("x5")=f;
    register size x16 __asm__("x16")=n;
    __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs"
        : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16)
        : "cc","memory");
    return (word)x0;
}
static void *kitsune_heap_map(size length) {
    word address=heap_syscall(RT_SYS_MMAP,0,length,RT_PROT_RW,RT_MAP_ANON_PRIVATE,(size)-1,0);
    return address<=0 ? 0 : (void *)(size)address;
}
static int kitsune_heap_unmap(void *start,size length) {
    return heap_syscall(RT_SYS_MUNMAP,(size)start,length,0,0,0,0)==0;
}
#endif

enum { ALIGNMENT=16, ARENA_SIZE=65536 };
typedef struct block Block;
typedef struct arena Arena;
struct block {
    Block *previous,*next;
    size space;
    /* requested == 0 means free; malloc(0) reserves one requested byte. */
    size requested;
};
struct arena {
    Arena *next;
    size extent;
};
_Static_assert(sizeof(Block)%ALIGNMENT==0 && sizeof(Arena)%ALIGNMENT==0,"heap alignment");

#ifdef __APPLE__
__attribute__((section("__DATA,__data")))
#endif
static Arena *arenas=0;

static size rounded(size n,size unit) {
    return n && n <= (size)-1-(unit-1) ? (n+unit-1)&~(unit-1) : 0;
}
static Block *first(Arena *a) {return (Block *)(a+1);}
static Arena *new_arena(size need) {
    const size headers=sizeof(Arena)+sizeof(Block);
    if (need>(size)-1-headers) return 0;
    size bytes=rounded(need+headers,ARENA_SIZE);
    if (!bytes) return 0;
    Arena *a=kitsune_heap_map(bytes);
    if (!a) return 0;
    a->next=arenas;
    a->extent=bytes;
    Block *b=first(a);
    b->previous=b->next=0;
    b->space=bytes-headers;
    b->requested=0;
    arenas=a;
    return a;
}

static void merge_next(Block *b) {
    Block *following=b->next;
    if (!following || following->requested) return;
    b->space+=sizeof(Block)+following->space;
    b->next=following->next;
    if (b->next) b->next->previous=b;
}

static void split(Block *b,size need) {
    if (b->space-need<sizeof(Block)+ALIGNMENT) return;
    Block *tail=(Block *)((byte *)(b+1)+need);
    tail->previous=b;
    tail->next=b->next;
    tail->space=b->space-need-sizeof(Block);
    tail->requested=0;
    if (tail->next) tail->next->previous=tail;
    b->space=need;
    b->next=tail;
    merge_next(tail);
}

static Block *find_used(void *p,Arena **where) {
    size address=(size)p;
    for (Arena *a=arenas; a; a=a->next) {
        if (address<(size)a || address-(size)a>=a->extent) continue;
        for (Block *b=first(a); b; b=b->next)
            if (b->requested && (void *)(b+1)==p) { *where=a; return b; }
        break;
    }
    return 0;
}

static void *allocate(size n) {
    if (!n) n=1;
    const size need=rounded(n,ALIGNMENT);
    if (!need) { *__error()=RT_ENOMEM; return 0; }
    Block *found=0;
    for (Arena *a=arenas; a && !found; a=a->next)
        for (Block *b=first(a); b; b=b->next)
            if (!b->requested && b->space>=need) { found=b; break; }
    if (!found) {
        Arena *a=new_arena(need);
        if (!a) { *__error()=RT_ENOMEM; return 0; }
        found=first(a);
    }
    split(found,need);
    found->requested=n;
    return found+1;
}

void *malloc(size n) { return allocate(n); }
void free(void *p) {
    if (!p) return;
    Arena *a=0;
    Block *b=find_used(p,&a);
    if (!b) return; /* Invalid pointers are outside the API contract. */
    b->requested=0;
    merge_next(b);
    if (b->previous && !b->previous->requested) {
        b=b->previous;
        merge_next(b);
    }
    /* Keep a sole small arena for hot allocations, return other completely
     * free mappings. The list is modified only after successful unmapping. */
    if (!b->previous && !b->next && (a!=arenas || a->next || a->extent>ARENA_SIZE)) {
        Arena **link=&arenas;
        while (*link!=a) link=&(*link)->next;
        Arena *next=a->next;
        size length=a->extent;
        int saved=*__error();
        if (kitsune_heap_unmap(a,length)) *link=next;
        *__error()=saved;
    }
}

void *calloc(size n,size item) {
    if (item && n>(size)-1/item) { *__error()=RT_ENOMEM; return 0; }
    size bytes=n*item;
    byte *p=allocate(bytes);
    if (p) for (size i=0;i<bytes;++i) p[i]=0;
    return p;
}

void *realloc(void *p,size n) {
    if (!p) return allocate(n);
    if (!n) { free(p); return 0; }
    Arena *a=0;
    Block *b=find_used(p,&a);
    if (!b) { *__error()=RT_EINVAL; return 0; }
    const size need=rounded(n,ALIGNMENT);
    if (!need) { *__error()=RT_ENOMEM; return 0; }
    if (b->space>=need || (b->next && !b->next->requested
                            && b->space+sizeof(Block)+b->next->space>=need)) {
        if (b->space<need) merge_next(b);
        split(b,need);
        b->requested=n;
        return p;
    }
    byte *replacement=allocate(n);
    if (!replacement) return 0;
    const size old=b->requested;
    for (size i=0;i<old;++i) replacement[i]=((byte *)p)[i];
    free(p);
    return replacement;
}

void *malloc_type_malloc(size n,size type) { (void)type; return malloc(n); }
void *malloc_type_realloc(void *p,size n,size type) { (void)type; return realloc(p,n); }
