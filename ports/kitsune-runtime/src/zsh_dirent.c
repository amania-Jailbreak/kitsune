/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original LP64 directory stream; factual layout: darwin_directory_stream.jsonl.
 */
#include "zsh_dirent.h"

typedef unsigned long Size;
extern int open(const char *, int, ...);
extern int close(int);
extern long long lseek(int, long long, int);
extern int *__error(void);
extern void *malloc(Size);
extern void free(void *);

enum {
    DIRECTORY = 0x00100000, CLOEXEC = 0x01000000,
    EBADF_ = 9, ENOMEM_ = 12, EIO_ = 5,
    BATCH = 1024, WIRE_NAME = 21, WIRE_MAX = 255, ALIGN = 8,
};

_Static_assert(sizeof(struct dirent)==1048 && _Alignof(struct dirent)==8, "LP64 dirent size");
_Static_assert(__builtin_offsetof(struct dirent,d_ino)==0, "inode");
_Static_assert(__builtin_offsetof(struct dirent,d_seekoff)==8, "cookie");
_Static_assert(__builtin_offsetof(struct dirent,d_reclen)==16, "record length");
_Static_assert(__builtin_offsetof(struct dirent,d_namlen)==18, "name length");
_Static_assert(__builtin_offsetof(struct dirent,d_type)==20, "type");
_Static_assert(__builtin_offsetof(struct dirent,d_name)==WIRE_NAME, "name");

struct KitsuneDir {
    int fd;
    unsigned cursor, used;
    unsigned failed;
    _Alignas(8) unsigned char records[BATCH];
    struct dirent entry;
};

#ifdef KITSUNE_DIRENT_HOST_TEST
extern long kitsune_test_getdirentries(int, unsigned char *, Size);
#define get_records kitsune_test_getdirentries
#else
static long get_records(int fd, unsigned char *bytes, Size count) {
    register Size x0 __asm__("x0") = (unsigned)fd;
    register Size x1 __asm__("x1") = (Size)bytes;
    register Size x2 __asm__("x2") = count;
    register Size x3 __asm__("x3") = 0;
    register Size x16 __asm__("x16") = 196;
    __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0)
                     : "r"(x1),"r"(x2),"r"(x3),"r"(x16) : "cc","memory");
    return (long)x0;
}
#endif

static unsigned short little16(const unsigned char *p) {
    return (unsigned short)(p[0] | ((unsigned)p[1]<<8));
}
static unsigned long long little64(const unsigned char *p) {
    unsigned long long value=0;
    for (unsigned n=0;n<8;++n) value|=(unsigned long long)p[n]<<(8*n);
    return value;
}

DIR *opendir(const char *path) {
    int old=*__error();
    int fd=open(path,DIRECTORY|CLOEXEC);
    if (fd<0) return 0;
    DIR *d=malloc(sizeof *d);
    if (!d) {
        (void)close(fd);
        *__error()=ENOMEM_;
        return 0;
    }
    d->fd=fd;
    d->cursor=d->used=d->failed=0;
    *__error()=old;
    return d;
}

struct dirent *readdir(DIR *d) {
    if (!d) { *__error()=EBADF_; return 0; }
    if (d->failed) { *__error()=EIO_; return 0; }
    if (d->cursor==d->used) {
        long count=get_records(d->fd,d->records,sizeof d->records);
        if (count<0) { *__error()=(int)-count; return 0; }
        if (count==0) return 0;
        if ((Size)count>sizeof d->records) goto malformed;
        d->cursor=0;
        d->used=(unsigned)count;
    }
    unsigned remaining=d->used-d->cursor;
    const unsigned char *p=d->records+d->cursor;
    if (remaining<WIRE_NAME+1) goto malformed;
    unsigned reclen=little16(p+16), namlen=little16(p+18);
    if (!namlen || namlen>WIRE_MAX || reclen>remaining ||
        reclen!=((WIRE_NAME+namlen+1+ALIGN-1)&~(ALIGN-1)) || p[WIRE_NAME+namlen]!=0)
        goto malformed;
    for (unsigned n=0;n<namlen;++n)
        if (p[WIRE_NAME+n]==0 || p[WIRE_NAME+n]=='/') goto malformed;

    d->entry.d_ino=little64(p);
    d->entry.d_seekoff=little64(p+8);
    d->entry.d_reclen=(unsigned short)reclen;
    d->entry.d_namlen=(unsigned short)namlen;
    d->entry.d_type=p[20];
    for (unsigned n=0;n<=namlen;++n) d->entry.d_name[n]=(char)p[WIRE_NAME+n];
    d->cursor+=reclen;
    return &d->entry;

malformed:
    d->failed=1;
    *__error()=EIO_;
    return 0;
}

int closedir(DIR *d) {
    if (!d) { *__error()=EBADF_; return -1; }
    int status=close(d->fd);
    int error=*__error();
    free(d);
    *__error()=error;
    return status;
}

void rewinddir(DIR *d) {
    if (!d) { *__error()=EBADF_; return; }
    if (lseek(d->fd,0,0)==0) d->used=d->cursor=d->failed=0;
}
