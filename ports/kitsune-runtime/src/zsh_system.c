// SPDX-License-Identifier: MIT OR Apache-2.0
// Live kernel configuration and arm64 Darwin stat64 veneers.
typedef unsigned long Word;
typedef unsigned int U32;
typedef struct { Word result; unsigned failed; } Reply;
extern int *__error(void);

enum {
    BSD_STAT = 188, BSD_FSTAT = 189, BSD_LSTAT = 190, BSD_SYSCTL = 202,
    SC_CHILD_MAX = 2, SC_CLK_TCK = 3, SC_OPEN_MAX = 5, SC_PAGESIZE = 29,
    CTL_KERN = 1, CTL_HW = 6, KERN_MAXFILESPERPROC = 29, KERN_MAXPROCPERUID = 30,
    HW_PAGESIZE = 7, ERR_IO = 5, ERR_INVAL = 22, ERR_NOSYS = 78,
};

static Reply call(Word number, Word a, Word b, Word c, Word d) {
    register Word x0 __asm__("x0") = a;
    register Word x1 __asm__("x1") = b;
    register Word x2 __asm__("x2") = c;
    register Word x3 __asm__("x3") = d;
    register Word x4 __asm__("x4") = 0;
    register Word x5 __asm__("x5") = 0;
    register Word x16 __asm__("x16") = number;
    unsigned failed;
    __asm__ volatile("svc #0x80\n\tcset %w[failed], cs"
        : "+r"(x0), [failed] "=&r"(failed)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16)
        : "cc", "memory");
    return (Reply){x0, failed};
}

static long error(int code) {
    *__error() = code;
    return -1;
}

static long value_from_kernel(int group, int selector) {
    const int mib[2] = {group, selector};
    U32 value = 0;
    Word bytes = sizeof(value);
    Reply r = call(BSD_SYSCTL, (Word)mib, 2, (Word)&value, (Word)&bytes);
    if (r.failed) return error((int)r.result);
    if (bytes != sizeof(value) || !value) return error(ERR_IO);
    return (long)value;
}

long sysconf(int selector) {
    switch (selector) {
    case SC_OPEN_MAX: return value_from_kernel(CTL_KERN, KERN_MAXFILESPERPROC);
    case SC_CHILD_MAX: return value_from_kernel(CTL_KERN, KERN_MAXPROCPERUID);
    case SC_PAGESIZE: return value_from_kernel(CTL_HW, HW_PAGESIZE);
    // This is not CNTFRQ_EL0: it would be the resolution of POSIX times().
    case SC_CLK_TCK: return error(ERR_NOSYS);
    default: return error(ERR_INVAL);
    }
}

static int stat_result(Word selector, Word address_or_fd, void *buffer) {
    Reply r = call(selector, address_or_fd, (Word)buffer, 0, 0);
    return r.failed ? (int)error((int)r.result) : (int)r.result;
}

int stat(const char *path, void *buffer) { return stat_result(BSD_STAT, (Word)path, buffer); }
int lstat(const char *path, void *buffer) { return stat_result(BSD_LSTAT, (Word)path, buffer); }
int fstat(int fd, void *buffer) { return stat_result(BSD_FSTAT, (Word)(long)fd, buffer); }

// The publicly measured Darwin LP64 layouts differ in the subsecond type:
// timeval contains a signed 32-bit microseconds word followed by padding.
typedef struct { long seconds; int microseconds; unsigned pad; } WallTime;
typedef struct { long seconds, nanoseconds; } ClockTime;
typedef struct { U32 numerator, denominator; } Timebase;
_Static_assert(sizeof(WallTime) == 16 && _Alignof(WallTime) == 8
    && __builtin_offsetof(WallTime, microseconds) == 8, "Darwin timeval");
_Static_assert(sizeof(ClockTime) == 16 && _Alignof(ClockTime) == 8
    && __builtin_offsetof(ClockTime, nanoseconds) == 8, "Darwin timespec");

enum {
    BSD_GETTIMEOFDAY = 116, KERN_HOSTNAME = 10, KERN_BOOTTIME = 21,
    CLOCK_REALTIME_ID = 0, CLOCK_MONOTONIC_RAW_ID = 4,
    CLOCK_MONOTONIC_ID = 6, CLOCK_UPTIME_RAW_ID = 8,
    ERR_NOENT = 2, ERR_NOMEM = 12, ERR_FAULT = 14, ERR_NAMELONG = 63,
    ERR_NOTSUP = 45, ERR_OVERFLOW = 84,
};

static Reply kernel_named_value(int selector, void *value, Word *length) {
    const int mib[2] = {CTL_KERN, selector};
    return call(BSD_SYSCTL, (Word)mib, 2, (Word)value, (Word)length);
}

int gethostname(char *name, Word capacity) {
    Word needed = 0;
    Reply r = kernel_named_value(KERN_HOSTNAME, 0, &needed);
    if (r.failed) return (int)error((int)r.result);
    if (!needed) return (int)error(ERR_IO);
    if (needed > capacity) return (int)error(ERR_NAMELONG);
    if (!name) return (int)error(ERR_FAULT);
    // The kernel, not libc, copies to the caller address. Give it the actual
    // capacity so concurrent name changes can never overrun the buffer.
    r = kernel_named_value(KERN_HOSTNAME, name, &capacity);
    if (r.failed)
        return (int)error(r.result == ERR_NOMEM ? ERR_NAMELONG : (int)r.result);
    return 0;
}

// Darwin's public struct utsname has five consecutive 256-byte char arrays.
enum {
    UTS_FIELD_LEN = 256, UTS_KERN_OSTYPE = 1, UTS_KERN_OSRELEASE = 2,
    UTS_KERN_VERSION = 4, UTS_HW_MACHINE = 1,
};
typedef struct {
    char sysname[UTS_FIELD_LEN], nodename[UTS_FIELD_LEN], release[UTS_FIELD_LEN];
    char version[UTS_FIELD_LEN], machine[UTS_FIELD_LEN];
} UtsName;
_Static_assert(sizeof(UtsName) == 1280 && _Alignof(UtsName) == 1
    && __builtin_offsetof(UtsName, machine) == 1024, "Darwin utsname");

static int uname_field(int group, int selector, char *field) {
    const int mib[2] = {group, selector};
    Word length = UTS_FIELD_LEN;
    Reply r = call(BSD_SYSCTL, (Word)mib, 2, (Word)field, (Word)&length);
    if (r.failed)
        return (int)error(r.result == ERR_NOMEM ? ERR_OVERFLOW : (int)r.result);
    if (!length || length > UTS_FIELD_LEN || field[length - 1] != '\0')
        return (int)error(ERR_IO);
    for (Word i = length; i < UTS_FIELD_LEN; ++i) field[i] = '\0';
    return 0;
}

int uname(UtsName *out) {
    if (!out) return (int)error(ERR_FAULT);
    UtsName identity;
    // Commit to the caller only after all five independently queried fields
    // are valid. A missing or oversized field leaves the caller untouched.
    if (uname_field(CTL_KERN, UTS_KERN_OSTYPE, identity.sysname)
        || uname_field(CTL_KERN, KERN_HOSTNAME, identity.nodename)
        || uname_field(CTL_KERN, UTS_KERN_OSRELEASE, identity.release)
        || uname_field(CTL_KERN, UTS_KERN_VERSION, identity.version)
        || uname_field(CTL_HW, UTS_HW_MACHINE, identity.machine))
        return -1;
    *out = identity;
    return 0;
}

static int require_realtime(void) {
    // A legacy kernel exposed an unscaled hardware count as gettimeofday.
    // Do not silently return that as Unix time: require the companion wall
    // clock MIB, which is only published when an RTC boot anchor is available.
    WallTime boot;
    Word length = sizeof(boot);
    Reply r = kernel_named_value(KERN_BOOTTIME, &boot, &length);
    if (r.failed) {
        if (r.result == ERR_NOENT || r.result == ERR_INVAL || r.result == ERR_NOTSUP)
            return (int)error(ERR_NOSYS);
        return (int)error((int)r.result);
    }
    if (length != sizeof(boot) || boot.microseconds < 0 || boot.microseconds >= 1000000)
        return (int)error(ERR_IO);
    return 0;
}

int gettimeofday(WallTime *value, void *legacy_timezone) {
    if (require_realtime() < 0) return -1;
    Reply r = call(BSD_GETTIMEOFDAY, (Word)value, (Word)legacy_timezone, 0, 0);
    return r.failed ? (int)error((int)r.result) : (int)r.result;
}

long time(long *result) {
    WallTime now;
    if (gettimeofday(&now, 0) < 0) return -1;
    if (result) *result = now.seconds;
    return now.seconds;
}

static Word mach_value(long index, Word argument) {
    register Word x0 __asm__("x0") = argument;
    register Word x16 __asm__("x16") = (Word)index;
    // Mach traps report x0 directly and do not set the BSD carry convention.
    __asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x16) : "cc", "memory");
    return x0;
}

// Convert a bounded POSIX seconds value to an absolute-timer interval,
// rounding forward so successful sleep never ends early.
static int sleep_ticks(unsigned seconds, Timebase rate, Word *ticks) {
    const Word ns = (Word)seconds * 1000000000UL;
    const Word n = rate.numerator, d = rate.denominator;
    const Word whole = ns / n;
    const Word tail = ((ns % n) * d + n - 1) / n;
    if (whole > ((~0UL) - tail) / d) return 0;
    *ticks = whole * d + tail;
    return 1;
}

unsigned sleep(unsigned seconds) {
    if (!seconds) return 0;
    Timebase rate = {0, 0};
    if (mach_value(-89, (Word)&rate) || !rate.numerator || !rate.denominator)
        return seconds;
    Word interval;
    if (!sleep_ticks(seconds, rate, &interval)) return seconds;
    const Word now = mach_value(-3, 0);
    if (interval > (~0UL) - now) return seconds;
    const Word deadline = now + interval;
    (void)mach_value(-90, deadline);
    const Word end = mach_value(-3, 0);
    if (end >= deadline) return 0;
    if (end <= now) return seconds;
    // A signal may wake the Mach wait before its deadline. Return the
    // rounded-up remaining seconds, never a fabricated full success.
    unsigned low = 1, high = seconds;
    while (low < high) {
        const unsigned mid = low + (high - low) / 2;
        Word span;
        if (!sleep_ticks(mid, rate, &span) || span >= deadline - end) high = mid;
        else low = mid + 1;
    }
    return low;
}

static int monotonic(ClockTime *result, long trap) {
    const Word billion = 1000000000UL;
    const Word limit = (~0UL) >> 1;
    Timebase rate = {0, 0};
    if (mach_value(-89, (Word)&rate) || !rate.numerator || !rate.denominator)
        return (int)error(ERR_NOSYS);
    const Word ticks = mach_value(trap, 0);
    const Word whole = ticks / rate.denominator;
    const Word fraction = (ticks % rate.denominator) * rate.numerator / rate.denominator;
    // Split before multiplication; no 128-bit compiler runtime is required.
    const Word seconds_unit = whole / billion;
    const Word fragment = (whole % billion) * rate.numerator + fraction;
    const Word carry_seconds = fragment / billion;
    if (seconds_unit > (limit - carry_seconds) / rate.numerator)
        return (int)error(ERR_OVERFLOW);
    result->seconds = (long)(seconds_unit * rate.numerator + carry_seconds);
    result->nanoseconds = (long)(fragment % billion);
    return 0;
}

int clock_gettime(int clock, ClockTime *result) {
    if (clock != CLOCK_REALTIME_ID && clock != CLOCK_MONOTONIC_ID
        && clock != CLOCK_MONOTONIC_RAW_ID && clock != CLOCK_UPTIME_RAW_ID)
        return (int)error(ERR_INVAL);
    if (!result) return (int)error(ERR_FAULT);
    if (clock == CLOCK_REALTIME_ID) {
        WallTime now;
        if (gettimeofday(&now, 0) < 0) return -1;
        if (now.microseconds < 0 || now.microseconds >= 1000000)
            return (int)error(ERR_IO);
        result->seconds = now.seconds;
        result->nanoseconds = (long)now.microseconds * 1000;
        return 0;
    }
    // -4 selects the continuous timer. -3 is the uptime/raw timer. On the
    // current QEMU kernel these share an always-on source (no suspend support).
    return monotonic(result, clock == CLOCK_UPTIME_RAW_ID ? -3 : -4);
}

// No controlling login label is inferred from the process uid or environment.
static unsigned char login_name[64];
char *getlogin(void) {
    Reply r=call(49,(Word)login_name,sizeof(login_name),0,0);
    if (r.failed) { (void)error((int)r.result); return 0; }
    return (char *)login_name;
}

int access(const char *path,int mode) {
    const Reply r=call(33,(Word)path,(Word)(unsigned)mode,0,0);
    return r.failed ? (int)error((int)r.result) : (int)r.result;
}

int getrusage(int who,void *output) {
    const Reply r=call(117,(Word)(long)who,(Word)output,0,0);
    return r.failed ? (int)error((int)r.result) : (int)r.result;
}

// Real BSD wait4 return convention for the standard waiting veneers.
int wait4(int pid,int *status,int options,void *usage) {
    Reply r=call(7,(Word)(long)pid,(Word)status,(Word)(unsigned)options,(Word)usage);
    return r.failed ? (int)error((int)r.result) : (int)r.result;
}
int wait3(int *status,int options,void *usage) { return wait4(-1,status,options,usage); }
int waitpid(int pid,int *status,int options) { return wait4(pid,status,options,0); }
int wait(int *status) { return wait4(-1,status,0,0); }
