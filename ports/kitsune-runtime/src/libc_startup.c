// SPDX-License-Identifier: MIT OR Apache-2.0
// Original single-context POSIX environment support, not an Apple initializer.
#include "abi.h"
typedef __SIZE_TYPE__ Size;
extern void *malloc(Size);
extern void free(void *);
extern int *__error(void);
#ifdef KITSUNE_STDIO_AUTO_ATTACH
extern void kitsune_stdio_attach(void);
#endif

enum { ENV_CAPACITY = 64, MAX_ENTRY = 4096 };
static char *entries[ENV_CAPACITY + 1];
static unsigned char owned[ENV_CAPACITY];
static Size used;
char **environ;

#ifdef KITSUNE_SUPERVISED_TASK_SELF
_Static_assert(sizeof(unsigned int) == 4, "Darwin mach_port_t width");
unsigned int mach_task_self_;

__attribute__((visibility("hidden"))) void kitsune_refresh_task_self(void) {
    register unsigned long name __asm__("x0") = 0;
    register long call __asm__("x16") = -28;
    __asm__ volatile("svc #0x80" : "+r"(name) : "r"(call) : "cc", "memory");
    // The scope tag is a private Kitsune ABI, not a public Darwin name format.
    // Do not cache legacy-global names for the currently unsupported owner.
    mach_task_self_ = name > 0x40000000UL && name <= 0x7fffffffUL
        ? (unsigned int)name : 0;
}
#endif

static int failure(int code) {
    *__error()=code;
    return -1;
}

static Size length(const char *p) {
    if (!p) return MAX_ENTRY;
    for (Size i=0; i<MAX_ENTRY; ++i)
        if (!p[i]) return i;
    return MAX_ENTRY;
}

static Size name_length(const char *key) {
    Size n=length(key);
    if (!n || n==MAX_ENTRY) return 0;
    for (Size i=0; i<n; ++i)
        if (key[i]=='=') return 0;
    return n;
}

static int matches(const char *entry, const char *key, Size n) {
    for (Size i=0; i<n; ++i)
        if (entry[i]!=key[i]) return 0;
    return entry[n]=='=';
}

// Project-private boot hook. envp is kernel-provided, NUL-terminated and
// remains live on the initial guest stack. No entry is installed on failure.
#ifdef KITSUNE_NO_ENV_STARTUP
__attribute__((visibility("hidden")))
#endif
int kitsune_libc_startup(char **envp) {
    Size n=0;
    if (!envp) return failure(RT_EINVAL);
    while (n<=ENV_CAPACITY && envp[n]) {
        if (n==ENV_CAPACITY || length(envp[n])==MAX_ENTRY) return failure(RT_EINVAL);
        ++n;
    }
    if (environ) return failure(RT_EINVAL); // once per image
    for (Size i=0; i<n; ++i) entries[i]=envp[i];
    used=n;
    entries[n]=0;
    environ=entries;
#ifdef KITSUNE_SUPERVISED_TASK_SELF
    kitsune_refresh_task_self();
#endif
#ifdef KITSUNE_STDIO_AUTO_ATTACH
    kitsune_stdio_attach();
#endif
    return 0;
}

char *getenv(const char *name) {
    Size n=name_length(name);
    if (!n || !environ) return 0;
    for (Size i=0; i<ENV_CAPACITY && environ[i]; ++i)
        if (matches(environ[i],name,n)) return environ[i]+n+1;
    return 0;
}

static Size find(const char *name, Size n) {
    for (Size i=0; i<used; ++i)
        if (matches(entries[i],name,n)) return i;
    return used;
}

static void replace(Size at, char *entry, unsigned is_owned) {
    char *previous=at<used && owned[at] ? entries[at] : 0;
    if (at==used) ++used;
    entries[at]=entry;
    owned[at]=(unsigned char)is_owned;
    entries[used]=0;
    if (previous && previous!=entry) free(previous);
}

int setenv(const char *name, const char *value, int overwrite) {
    Size n=name_length(name), len=length(value);
    if (environ!=entries || !n || len==MAX_ENTRY || n+len+2>MAX_ENTRY)
        return failure(RT_EINVAL);
    Size at=find(name,n);
    if (at<used && !overwrite) return 0;
    if (at==ENV_CAPACITY) return failure(RT_ENOMEM);
    char *entry=malloc(n+len+2);
    if (!entry) return -1;
    for (Size i=0; i<n; ++i) entry[i]=name[i];
    entry[n]='=';
    for (Size i=0; i<=len; ++i) entry[n+i+1]=value[i];
    replace(at,entry,1);
    return 0;
}

int putenv(char *string) {
    Size len=length(string), n=0;
    if (environ!=entries || len==MAX_ENTRY) return failure(RT_EINVAL);
    while (n<len && string[n]!='=') ++n;
    if (!n || n==len) return failure(RT_EINVAL);
    Size at=find(string,n);
    if (at==ENV_CAPACITY) return failure(RT_ENOMEM);
    // An entry already owned by us must remain freeable on later removal.
    replace(at,string,(unsigned)(at<used && owned[at] && entries[at]==string));
    return 0;
}

int unsetenv(const char *name) {
    Size n=name_length(name);
    if (environ!=entries || !n) return failure(RT_EINVAL);
    // Copy name first: it may point inside an environment entry later freed.
    char key[MAX_ENTRY];
    for (Size i=0; i<n; ++i) key[i]=name[i];
    for (Size i=0; i<used;) {
        if (!matches(entries[i],key,n)) { ++i; continue; }
        if (owned[i]) free(entries[i]);
        for (Size j=i; j+1<used; ++j) {
            entries[j]=entries[j+1];
            owned[j]=owned[j+1];
        }
        --used;
        entries[used]=0;
        owned[used]=0;
    }
    return 0;
}
