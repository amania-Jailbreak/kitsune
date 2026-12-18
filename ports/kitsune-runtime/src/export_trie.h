// SPDX-License-Identifier: MIT OR Apache-2.0
#ifndef KITSUNE_EXPORT_TRIE_H
#define KITSUNE_EXPORT_TRIE_H

// Freestanding exact-name reader. ABI data: spec/export-trie.json.
// The parser shares its source with the host test; no Apple headers or code.
typedef unsigned char ExportByte;
typedef unsigned long ExportWord;
enum ExportResult {
    EXPORT_INVALID = -2, EXPORT_UNSUPPORTED = -1,
    EXPORT_MISSING = 0, EXPORT_FOUND = 1
};

static int export_uleb(const ExportByte *data, ExportWord end, ExportWord *at,
                       ExportWord *out) {
    ExportWord v=0;
    for (unsigned bit=0;bit<64 && *at<end;bit+=7) {
        ExportByte b=data[(*at)++];
        if (bit==63 && b>1) return 0;
        v |= (ExportWord)(b&127)<<bit;
        if (!(b&128)) {
            *out=v;
            return 1;
        }
    }
    return 0;
}

static enum ExportResult export_trie_find(const ExportByte *data, ExportWord length,
                                           const ExportByte *name, ExportWord name_size,
                                           ExportWord *address) {
    enum { MAX_NAME = 255, MAX_TRIE = 1048576 };
    // A selected node consumes at least one name byte. Track visited node
    // ranges, not just their starts: entering prior metadata is invalid too.
    struct { unsigned from, to; } seen[MAX_NAME+1];
    unsigned depth=0;
    ExportWord node=0, consumed=0;
    if (!data || !name || !address || !name_size || name_size>MAX_NAME
        || !length || length>MAX_TRIE) return EXPORT_INVALID;
    for (;;) {
        if (node>=length || depth==MAX_NAME+1) return EXPORT_INVALID;
        ExportWord cursor=node, terminal_size;
        if (!export_uleb(data,length,&cursor,&terminal_size)
            || terminal_size>=length-cursor) return EXPORT_INVALID;
        ExportWord terminal=cursor, terminal_end=cursor+terminal_size;
        cursor=terminal_end;
        unsigned children=data[cursor++];
        ExportWord initial_bytes[4]={0};
        ExportWord next=0, matched=0;
        for (unsigned c=0;c<children;++c) {
            ExportWord edge=cursor;
            while (cursor<length && data[cursor]
                   && cursor-edge<=MAX_NAME) ++cursor;
            ExportWord n=cursor-edge;
            if (!n || n>MAX_NAME || cursor==length || data[cursor])
                return EXPORT_INVALID;
            unsigned first=data[edge];
            ExportWord mask=1UL<<(first%64);
            if (initial_bytes[first/64]&mask) return EXPORT_INVALID;
            initial_bytes[first/64]|=mask;
            ++cursor;
            ExportWord target;
            if (!export_uleb(data,length,&cursor,&target)
                || !target || target>=length) return EXPORT_INVALID;
            if (n<=name_size-consumed) {
                ExportWord j=0;
                while (j<n && data[edge+j]==name[consumed+j]) ++j;
                if (j==n) { next=target; matched=n; }
            }
        }
        for (unsigned i=0;i<depth;++i)
            if (node<seen[i].to && seen[i].from<cursor) return EXPORT_INVALID;
        seen[depth].from=(unsigned)node;
        seen[depth++].to=(unsigned)cursor;
        if (consumed==name_size) {
            if (!terminal_size) return EXPORT_MISSING;
            ExportWord flags, value;
            if (!export_uleb(data,terminal_end,&terminal,&flags)) return EXPORT_INVALID;
            // Weak definitions, TLS, absolute addresses, forwarded exports
            // and stubs/resolvers need separate ABI policies.
            if (flags!=0) return EXPORT_UNSUPPORTED;
            if (!export_uleb(data,terminal_end,&terminal,&value)
                || terminal!=terminal_end) return EXPORT_INVALID;
            *address=value;
            return EXPORT_FOUND;
        }
        if (!matched) return EXPORT_MISSING;
        if (next>=node && next<cursor) return EXPORT_INVALID;
        consumed+=matched;
        node=next;
    }
}

#endif
