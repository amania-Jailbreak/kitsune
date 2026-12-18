/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Kitsune PID 1 bootstrap; not Apple's launchd or a completed supervisor. */

typedef unsigned long u64;
typedef unsigned int u32;

struct result {
    u64 value;
    unsigned carry;
};

static struct result call5(long number, u64 arg0, u64 arg1, u64 arg2, u64 arg3, u64 arg4) {
    register u64 x0 __asm__("x0") = arg0;
    register u64 x1 __asm__("x1") = arg1;
    register u64 x2 __asm__("x2") = arg2;
    register u64 x3 __asm__("x3") = arg3;
    register u64 x4 __asm__("x4") = arg4;
    register long x16 __asm__("x16") = number;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry], cs"
        : "+r"(x0), [carry] "=&r"(carry)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x16)
        : "cc", "memory");
    return (struct result){x0, carry};
}

static struct result svc(long number, u64 a, u64 b, u64 c, u64 d) {
    return call5(number, a, b, c, d, 0);
}

struct configuration {
    unsigned period;
    unsigned retries;
    char program[64];
    char background[64];
};

static int equals(const char *s, const char *t) {
    while (*s && *s == *t) {
        ++s;
        ++t;
    }
    return *s == *t;
}

static int result_is(struct result r, u64 value) {
    return !r.carry && r.value == value;
}

static void message(const char *line) {
    u64 length = 0;
    while (line[length])
        ++length;
    (void)svc(4, 2, (u64)line, length, 0);
}

__attribute__((noreturn)) static void fail(const char *line, unsigned status) {
    message(line);
    (void)svc(1, status, 0, 0, 0);
    __builtin_trap();
}

static int verify_identity(u64 argc, const char *const *argv) {
    u32 child_status = 0x2b3c4d5eU;
    struct result child = svc(7, (u64)-1, (u64)&child_status, 1, 0);
    return argc == 1 && argv && argv[0] && !argv[1]
        && equals(argv[0], "/sbin/launchd")
        && result_is(svc(20, 0, 0, 0, 0), 1)
        && result_is(svc(0, 20, 0, 0, 0), 1)
        && result_is(svc(39, 0, 0, 0, 0), 0)
        && result_is(svc(24, 0, 0, 0, 0), 0)
        && result_is(svc(25, 0, 0, 0, 0), 0)
        && result_is(svc(47, 0, 0, 0, 0), 0)
        && result_is(svc(43, 0, 0, 0, 0), 0)
        && child.carry && child.value == 10 && child_status == 0x2b3c4d5eU;
}

static int parse_path(const char *buf, u64 count, unsigned *cursor, char *out) {
    unsigned i = *cursor, end = i;
    while (end < count && buf[end] != '\n')
        ++end;
    const unsigned length = end - i;
    if (end == count || length < 2 || length >= 64 || buf[i] != '/')
        return 0;
    for (unsigned k = 0; k < length; ++k) {
        const char c = buf[i + k];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '/'))
            return 0;
        out[k] = c;
    }
    out[length] = 0;
    *cursor = end + 1;
    return 1;
}

static int prefix(const char *buf, u64 count, unsigned at, const char *key) {
    for (unsigned i = 0; key[i]; ++i)
        if (at + i >= count || buf[at + i] != key[i])
            return 0;
    return 1;
}

static int parse_config(const char *buf, u64 count, struct configuration *config) {
    static const char header[] = "KITSUNE-LAUNCHD/1\nperiod_ms=";
    static const char job[] = "program=";
    const unsigned first = sizeof(header) - 1;
    if (count <= first || buf[count - 1] != '\n')
        return 0;
    for (unsigned i = 0; i < first; ++i)
        if (buf[i] != header[i])
            return 0;
    unsigned i = first, period = 0;
    while (i < count && buf[i] >= '0' && buf[i] <= '9' && i - first < 4) {
        period = period * 10 + (unsigned)(buf[i] - '0');
        ++i;
    }
    if (period < 20 || period > 1000 || i >= count || buf[i++] != '\n')
        return 0;
    for (unsigned k = 0; k < sizeof(job) - 1; ++k)
        if (i >= count || buf[i++] != job[k])
            return 0;
    if (!parse_path(buf, count, &i, config->program))
        return 0;
    config->period = period;
    config->retries = 0;
    config->background[0] = 0;
    if (prefix(buf, count, i, "retries=")) {
        i += sizeof("retries=") - 1;
        if (count - i < 2 || buf[i] < '0' || buf[i] > '3' || buf[i+1] != '\n')
            return 0;
        config->retries = (unsigned)(buf[i] - '0');
        i += 2;
    }
    if (prefix(buf, count, i, "background=")) {
        i += sizeof("background=") - 1;
        if (!parse_path(buf, count, &i, config->background))
            return 0;
    }
    return i == count;
}

static int load_config(struct configuration *out) {
    char bytes[192];
    u64 used = 0;
    struct result config = svc(5, (u64)"/etc/kitsune/launchd.conf", 0, 0, 0);
    if (config.carry)
        return 0;
    for (;;) {
        char extra;
        const int full = used == sizeof(bytes);
        u64 count = full ? 1 : sizeof(bytes) - used;
        struct result read = svc(3, config.value, (u64)(full ? &extra : bytes + used), count, 0);
        if (read.carry || read.value > count || (full && read.value)) {
            (void)svc(6, config.value, 0, 0, 0);
            return 0;
        }
        if (!read.value)
            break;
        used += read.value;
    }
    return result_is(svc(6, config.value, 0, 0, 0), 0) ? parse_config(bytes, used, out) : 0;
}

static u32 start_job(const char *path, const char *role, unsigned attempt) {
    u32 pid = 0;
    char attempt_env[] = "KITSUNE_ATTEMPT=1";
    attempt_env[sizeof(attempt_env) - 2] = (char)('0' + attempt);
    const char *const args[] = {path, role, 0};
    const char *const env[] = {"KITSUNE_SERVICE=bootstrap", attempt_env, 0};
    if (!result_is(call5(244, (u64)&pid, (u64)path, 0, (u64)args, (u64)env), 0) || pid <= 1)
        return 0;
    return pid;
}

static int run_initial_job(const char *path, unsigned attempt, u32 *status) {
    const u32 pid = start_job(path, "boot", attempt);
    return pid && result_is(svc(7, pid, (u64)status, 0, 0), pid);
}

static int background_alive(u32 pid) {
    u32 status = 0xa5a5a5a5U;
    return !pid || (result_is(svc(7, pid, (u64)&status, 1, 0), 0) && status == 0xa5a5a5a5U);
}

static u64 ticks_now(void) {
    u64 ticks;
    __asm__ volatile("isb\n\tmrs %0, cntpct_el0" : "=r"(ticks) : : "memory");
    return ticks;
}

static u64 timer_delta(unsigned millis) {
    u64 frequency;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    /* CNTFRQ_EL0 describes ticks per second in its 32-bit frequency field. */
    return (frequency & 0xffffffffUL) * millis / 1000;
}

static int wait_period(u64 delay) {
    const u64 now = ticks_now();
    if (!delay || now > ~0UL - delay)
        return 0;
    const u64 deadline = now + delay;
    /* Mach replies use their own return code, not the BSD carry convention. */
    return svc(-90, deadline, 0, 0, 0).value == 0 && ticks_now() >= deadline;
}

__attribute__((noreturn)) void launchd(u64 argc, const char *const *argv) {
    if (!verify_identity(argc, argv))
        fail("[launchd] FAIL identity or child ownership\n", 90);
    message("[launchd] PID 1 identity verified; no children\n");
    struct configuration config;
    if (!load_config(&config))
        fail("[launchd] FAIL boot configuration\n", 91);
    message("[launchd] boot configuration loaded\n");
    const u32 background = config.background[0] ? start_job(config.background, "background", 1) : 0;
    if (config.background[0] && !background)
        fail("[launchd] FAIL background start\n", 94);
    const u64 delay = timer_delta(config.period);
    for (unsigned attempt = 1; ; ++attempt) {
        u32 status = 0xffffffffU;
        if (!run_initial_job(config.program, attempt, &status))
            fail("[launchd] FAIL initial job could not start or be reaped\n", 93);
        if (status == 0) {
            message("[launchd] initial job exited 0 and was reaped\n");
            break;
        }
        if (attempt > config.retries)
            fail("[launchd] FAIL initial job exhausted its retry budget\n", 93);
        message("[launchd] unsuccessful job reaped; waiting before restart\n");
        if (!wait_period(delay))
            fail("[launchd] FAIL restart delay\n", 92);
        message("[launchd] restarting initial job after hardware deadline\n");
    }
    if (!wait_period(delay))
        fail("[launchd] FAIL hardware wait\n", 92);
    if (!background_alive(background))
        fail("[launchd] FAIL background stopped before readiness\n", 94);
    if (background)
        message("[launchd] background still live after startup job reap\n");
    message("[launchd] READY\n");
    if (!wait_period(delay))
        fail("[launchd] FAIL second hardware wait\n", 92);
    message("[launchd] alive after second hardware deadline\n");
    while (wait_period(delay))
        if (!background_alive(background))
            fail("[launchd] FAIL background stopped\n", 94);
    fail("[launchd] FAIL resident hardware wait\n", 92);
}
