/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original C/POSIX locale subset. The LP64 interface is specified in
 * spec/zsh-locale.json. No startup hook or pointer fixups are needed. */
typedef unsigned int u32;
typedef unsigned long u64;
_Static_assert(sizeof(u32) == 4 && sizeof(u64) == 8, "LP64 required");

enum { ALPHA=256, CONTROL=512, DIGIT=1024, GRAPH=2048, LOWER=4096,
       PUNCT=8192, SPACE=16384, UPPER=32768, HEX=65536, BLANK=131072, PRINT=262144 };
#define IN(C,A,B) ((C) >= (A) && (C) <= (B))
#define IS_UP(C) IN(C,'A','Z')
#define IS_LOW(C) IN(C,'a','z')
#define IS_DIG(C) IN(C,'0','9')
#define IS_GRAPH(C) IN(C,'!','~')
#define IS_SPACE(C) ((C) == ' ' || IN(C,9,13))
#define HEXVAL(C) (IS_DIG(C) ? (DIGIT | HEX | ((C)-'0')) : \
                   IN(C,'A','F') ? (HEX | ((C)-'A'+10)) : \
                   IN(C,'a','f') ? (HEX | ((C)-'a'+10)) : 0)
#define KIND(C) ((IS_UP(C) ? ALPHA | UPPER : 0) | (IS_LOW(C) ? ALPHA | LOWER : 0) | \
                 (IS_GRAPH(C) ? GRAPH | PRINT : 0) | ((C) == ' ' ? PRINT : 0) | \
                 (((C) < 32 || (C) == 127) ? CONTROL : 0) | (IS_SPACE(C) ? SPACE : 0) | \
                 (((C) == ' ' || (C) == 9) ? BLANK : 0) | \
                 ((IS_GRAPH(C) && !IS_UP(C) && !IS_LOW(C) && !IS_DIG(C)) ? PUNCT : 0) | HEXVAL(C))
#define LOW(C) (IS_UP(C) ? ((C) + 'a' - 'A') : (C))
#define UP(C) (IS_LOW(C) ? ((C) + 'A' - 'a') : (C))
#define ROW(F,B) F((B)+0),F((B)+1),F((B)+2),F((B)+3),F((B)+4),F((B)+5),F((B)+6),F((B)+7), \
                 F((B)+8),F((B)+9),F((B)+10),F((B)+11),F((B)+12),F((B)+13),F((B)+14),F((B)+15)
#define TABLE(F) {ROW(F,0),ROW(F,16),ROW(F,32),ROW(F,48),ROW(F,64),ROW(F,80),ROW(F,96),ROW(F,112), \
                  ROW(F,128),ROW(F,144),ROW(F,160),ROW(F,176),ROW(F,192),ROW(F,208),ROW(F,224),ROW(F,240)}

struct rune_range {u32 count; u64 storage;};
struct rune_data {
    char tag[8], encoding[32];
    u64 decode, encode;
    u32 invalid;
    u32 kind[256], lower[256], upper[256];
    struct rune_range kind_ranges, lower_ranges, upper_ranges;
    u64 private_encoding;
    u32 private_length, classes;
    u64 class_storage;
};
#define OFFSET(F,N) _Static_assert(__builtin_offsetof(struct rune_data,F) == (N), "ABI " #F)
OFFSET(kind,60); OFFSET(lower,1084); OFFSET(upper,2108); OFFSET(kind_ranges,3136);
OFFSET(private_encoding,3184); OFFSET(class_storage,3200);
_Static_assert(sizeof(struct rune_data) == 3208 && _Alignof(struct rune_data) == 8, "rune layout");

/* The declared object is exported at its own address, not as a pointer to a
 * second object. Legacy hooks and extended metadata are out of scope. */
struct rune_data _DefaultRuneLocale = {
    .encoding = "US-ASCII", .invalid = 0xffffffffU,
    .kind = TABLE(KIND), .lower = TABLE(LOW), .upper = TABLE(UP)
};

/* Darwin exposes a data cell and a distinct accessor for this C locale. */
int __mb_cur_max = 1;
int ___mb_cur_max(void) { return __mb_cur_max; }
static unsigned long rune_mask(int rune) {
    return rune >= 0 && rune < 256 ? _DefaultRuneLocale.kind[rune] : 0;
}
unsigned long __maskrune(int rune, unsigned long mask) {
    return rune_mask(rune) & mask;
}
int __tolower(int rune) {
    return rune >= 0 && rune < 256 ? (int)_DefaultRuneLocale.lower[rune] : rune;
}
int __toupper(int rune) {
    return rune >= 0 && rune < 256 ? (int)_DefaultRuneLocale.upper[rune] : rune;
}

extern char *getenv(const char *);
extern int *__error(void);
static char c_name[] = "C", ascii[] = "US-ASCII", dot[] = ".", empty[] = "";

static int equal(const char *s, const char *t) {
    while (*s && *s == *t) { ++s; ++t; }
    return *s == *t;
}
static int supported(const char *s) {
    return equal(s, "C") || equal(s, "POSIX");
}
static const char *category_env(int category) {
    switch (category) {
    case 1: return "LC_COLLATE";
    case 2: return "LC_CTYPE";
    case 3: return "LC_MONETARY";
    case 4: return "LC_NUMERIC";
    case 5: return "LC_TIME";
    case 6: return "LC_MESSAGES";
    default: return "";
    }
}
static const char *selection(int category) {
    const char *s = getenv("LC_ALL");
    if (s && *s) return s;
    s = getenv(category_env(category));
    if (s && *s) return s;
    s = getenv("LANG");
    return s && *s ? s : "C";
}
char *setlocale(int category, const char *name) {
    if (category < 0 || category > 6) { *__error() = 22; return 0; }
    if (!name) return c_name;
    if (*name) {
        if (supported(name)) return c_name;
    } else {
        int first = category ? category : 1;
        int last = category ? category : 6;
        for (int c = first; c <= last; ++c)
            if (!supported(selection(c))) { *__error() = 2; return 0; }
        return c_name;
    }
    *__error() = 2;
    return 0;
}
char *nl_langinfo(int item) {
    if (item == 0) return ascii;
    if (item == 50) return dot;
    return empty; /* Includes THOUSEP (51) in C/POSIX. */
}
