// SPDX-License-Identifier: MIT OR Apache-2.0
// A real dynamic client: this volatile import is not provided by the probe.
extern volatile unsigned int mach_task_self_;
extern int fork(void);
extern int execve(const char *, const char *const *, const char *const *);

extern long write(int, const void *, unsigned long);
static int (*volatile libc_fork)(void) = fork;
static int (*volatile libc_execve)(const char *, const char *const *, const char *const *) = execve;
static long (*volatile libc_write)(int, const void *, unsigned long) = write;
#define fork libc_fork
#define execve libc_execve
#define write libc_write
static unsigned int raw(long number) {
    register unsigned long result __asm__("x0") = 0;
    register long call __asm__("x16") = number;
    __asm__ volatile("svc #0x80" : "+r"(result) : "r"(call) : "cc", "memory");
    return (unsigned int)result;
}
static int tagged(unsigned int name) {
    return name > 0x40000000U && name <= 0x7fffffffU;
}
static int check(int condition, const char *s) {
    unsigned long len = 0;
    while (s[len]) ++len;
    write(2, s, len);
    write(2, condition ? ": PASS\n" : ": FAIL\n", 7);
    return condition;
}
static void encode(unsigned int word, char out[9]) {
    for (unsigned i = 0; i < 8; ++i)
        out[i] = 'A' + ((word >> (28 - i * 4)) & 15);
    out[8] = 0;
}
static unsigned int decode(const char *word) {
    unsigned int out = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (word[i] < 'A' || word[i] > 'P') return 0;
        out = out * 16 + (unsigned)(word[i] - 'A');
    }
    return word[8] ? 0 : out;
}
static int wait_child(int pid, int *status) {
    register long ret __asm__("x0") = pid;
    register int *stat __asm__("x1") = status;
    register long options __asm__("x2") = 0;
    register long usage __asm__("x3") = 0;
    register long call __asm__("x16") = 7;
    __asm__ volatile("svc #0x80\n\tcneg x0, x0, cs" : "+r"(ret), "+r"(stat)
                     : "r"(options), "r"(usage), "r"(call) : "cc", "memory");
    return (int)ret;
}
int main(int ac, const char **av) {
    unsigned int saved = mach_task_self_, actual = raw(-28);
    if (ac == 2) {
        if (!check(tagged(actual) && saved == actual && saved == decode(av[1]),
                   "TASKCACHE-EXEC-STARTUP")) return 31;
        int pid = fork();
        if (!pid) {
            unsigned int mine = raw(-28);
            return check(tagged(mine) && mine != saved && mach_task_self_ == mine
                           && raw(-29) == 5, "TASKCACHE-NESTED-FORK") ? 42 : 32;
        }
        int status = -1;
        return check(pid > 0 && wait_child(pid, &status) == pid && status == (42 << 8)
                     && mach_task_self_ == saved && raw(-28) == saved,
                     "TASKCACHE-NESTED-PARENT") ? 43 : 33;
    }
    if (!check(ac == 1 && actual != 0 && !tagged(actual) && saved == 0,
               "TASKCACHE-OWNER-LEGACY-NULL")) return 34;
    int pid = fork();
    if (!pid) {
        unsigned int mine = raw(-28);
        if (!check(tagged(mine) && mach_task_self_ == mine, "TASKCACHE-FIRST-FORK"))
            return 35;
        char buf[9];
        encode(mine, buf);
        const char *path = "/usr/bin/task-self-cache-probe";
        const char *args[] = {path, buf, 0}, *empty[] = {0};
        if (!check(execve("/usr/bin/task-self-cache-nonexistent", args, empty) == -1
                   && mach_task_self_ == mine, "TASKCACHE-FAILED-EXEC"))
            return 36;
        execve(path, args, empty);
        return 37;
    }
    int status = -1;
    int reaped = wait_child(pid, &status);
    // Legacy owner calls can mint different aliases; its cache must stay null.
    unsigned int later = raw(-28);
    return check(pid > 0 && reaped == pid && status == (43 << 8)
                 && mach_task_self_ == 0 && later != 0 && !tagged(later),
                 "TASKCACHE-OWNER-UNCHANGED") ? 0 : 38;
}
