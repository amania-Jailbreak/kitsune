// SPDX-License-Identifier: MIT OR Apache-2.0
// Original scoped POSIX terminal wrappers for Kitsune's Darwin-shaped ioctl.
typedef unsigned long Word;
extern int *__error(void);

enum { RT_IOCTL=54, RT_EINVAL=22 };
#define TIOCGETA 0x40487413UL
#define TIOCSETA 0x80487414UL
#define TIOCSETAW 0x80487415UL
#define TIOCSETAF 0x80487416UL
#define TIOCGWINSZ 0x40087468UL

static int request(int fd, Word code, const void *argument) {
    register Word x0 __asm__("x0")=(Word)(long)fd;
    register Word x1 __asm__("x1")=code;
    register Word x2 __asm__("x2")=(Word)argument;
    register Word x16 __asm__("x16")=RT_IOCTL;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry], cs"
        : "+r"(x0), [carry] "=&r"(carry)
        : "r"(x1), "r"(x2), "r"(x16) : "cc", "memory");
    if (!carry) return (int)x0;
    *__error()=(int)x0;
    return -1;
}

int ioctl(int fd, Word code, ...) {
    switch (code) {
    case TIOCGETA: case TIOCSETA: case TIOCSETAW: case TIOCSETAF: case TIOCGWINSZ: {
        __builtin_va_list ap;
        __builtin_va_start(ap,code);
        void *pointer=__builtin_va_arg(ap,void *);
        __builtin_va_end(ap);
        return request(fd,code,pointer);
    }
    default: return request(fd,code,0);
    }
}

int tcgetattr(int fd, void *termios) { return request(fd,TIOCGETA,termios); }

int tcsetattr(int fd, int when, const void *termios) {
    switch (when) {
    case 0: return request(fd,TIOCSETA,termios);
    case 1: return request(fd,TIOCSETAW,termios);
    case 2: return request(fd,TIOCSETAF,termios);
    default:
        *__error()=RT_EINVAL;
        return -1;
    }
}

int isatty(int fd) {
    Word termios[9]; // 72-byte Darwin LP64 termios record
    return tcgetattr(fd,termios)==0;
}


// Query/set the foreground group of the genuine controlling terminal.
int tcgetpgrp(int fd) {
    int group=0;
    return request(fd,0x40047477UL,&group) < 0 ? -1 : group;
}

int tcsetpgrp(int fd,int group) {
    return request(fd,0x80047476UL,&group);
}

// These fields are the unsigned 64-bit speeds in the public Darwin record.
Word cfgetospeed(const void *termios) {
    const unsigned char *p=(const unsigned char *)termios+64;
    Word result=0;
    for (unsigned i=0;i<8;i++) result|=(Word)p[i]<<(8*i);
    return result;
}

Word cfgetispeed(const void *termios) {
    const unsigned char *p=(const unsigned char *)termios+56;
    Word result=0;
    for (unsigned i=0;i<8;i++) result|=(Word)p[i]<<(8*i);
    return result;
}
