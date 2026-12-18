// SPDX-License-Identifier: MIT OR Apache-2.0
// Host-only adapter: no OS syscall, no execution of the guest contents.
#define memset fixture_memset
#define bzero fixture_bzero
#include "loader.c"
#undef memset
#undef bzero

i64 ksys(u64 a,u64 b,u64 c,u64 d,u64 e,u64 f,u64 n) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)n;
    return -1;
}

int host_export(const byte *file,u64 size,const byte *name,u64 n,u64 *va,u32 *prot) {
    Library lib={.file={file,size}};
    if (!parse(lib.file,DYLIB,&lib.image)) return EXPORT_INVALID;
    ExportAddress export;
    enum ExportResult result=lookup_export(&lib,(Span){name,n},&export);
    if (result==EXPORT_FOUND) {
        *va=export.address;
        *prot=export.segment->prot;
    }
    return result;
}

int host_trie(const byte *data,u64 size,const byte *name,u64 n,u64 *va) {
    return export_trie_find(data,size,name,n,va);
}
