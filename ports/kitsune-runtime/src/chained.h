// SPDX-License-Identifier: MIT OR Apache-2.0
#ifndef KITSUNE_CHAINED_H
#define KITSUNE_CHAINED_H
typedef unsigned char ChainByte;
typedef unsigned long ChainWord;
typedef long ChainSigned;

typedef struct {
    // Segment addresses are image-relative after discarding unmapped guards.
    ChainWord offset, file_size, size;
    unsigned prot;
} ChainSegment;

typedef struct {
    const ChainByte *blob;
    ChainWord length;
    ChainByte *base;
    ChainWord preferred_base;
    const ChainSegment *segments;
    unsigned segment_count, libraries;
    void *opaque;
    // Return zero unless this symbol defines an admissible pointer target.
    ChainWord (*resolve)(void *, unsigned, const ChainByte *, ChainWord,
                         ChainSigned);
    // Null if native user address PAC is unavailable. A successful signer
    // returns the actual instruction result through out, even if it happens
    // to have the same bit pattern as an unsigned pointer.
    int (*sign)(ChainWord target, ChainWord modifier, unsigned key, ChainWord *out);
    unsigned key_mask; // bits 0..3: IA, IB, DA, DB
} ChainInput;

typedef struct { ChainWord offset, value; } ChainFix;

enum { CHAIN_OK, CHAIN_INVALID, CHAIN_AUTH, CHAIN_RESOURCE };
enum { CHAIN_MAX_FIXUPS = 2048, CHAIN_MAX_IMPORTS = 1024 };
// Workspace must not alias the input image, blob, or callback-owned memory.
// A failure can change the workspace, but never any fixup in the input image.
int chain_apply(const ChainInput *, ChainFix *workspace, unsigned capacity);
#endif
