// SPDX-License-Identifier: MIT OR Apache-2.0
// Original env subset: -i, -u name, assignments, execute, or print.
typedef unsigned long Size;
extern int execve(const char *, char *const [], char *const []);
extern int *__error(void);
extern void *malloc(Size);
extern void _exit(int);
extern long write(int, const void *, Size);

static __typeof__(&execve) volatile run_exec = execve;
static __typeof__(&__error) volatile run_error = __error;
static __typeof__(&malloc) volatile run_malloc = malloc;
static __typeof__(&_exit) volatile run_exit = _exit;
static __typeof__(&write) volatile run_write = write;

static Size span(const char *s, char end) {
    Size n = 0;
    while (s[n] && s[n] != end) ++n;
    return n;
}
static int name_is(const char *entry, const char *name, Size n) {
    Size i = 0;
    while (i < n && entry[i] && entry[i] == name[i]) ++i;
    return i == n && entry[n] == '=';
}
static int output(int fd, const char *s) {
    Size remaining = span(s, 0);
    while (remaining) {
        long n = run_write(fd, s, remaining);
        if (n < 0 && *run_error() == 4) continue;
        if (n <= 0 || (Size)n > remaining) return -1;
        s += n; remaining -= (Size)n;
    }
    return 0;
}
static int run(char **args, char **values, Size total) {
    int direct = args[0][span(args[0], '/')] == '/';
    if (direct) {
        run_exec(args[0], args, values);
        return *run_error();
    }
    if (!*args[0]) return 2;
    const char *path = "/usr/bin:/bin";
    for (Size j = 0; j < total; ++j)
        if (name_is(values[j], "PATH", 4)) { path = values[j] + 5; break; }
    const Size command = span(args[0], 0);
    int denial = 0;
    for (;;) {
        const Size dir = span(path, ':');
        // PATH_MAX for Darwin is 1024 including the terminator.
        char full[1024];
        if (dir < sizeof(full) && command < sizeof(full) - dir - (dir != 0)) {
            Size i = 0;
            for (; i < dir; ++i) full[i] = path[i];
            if (dir) full[i++] = '/';
            for (Size j = 0; j <= command; ++j) full[i++] = args[0][j];
            run_exec(full, args, values);
            const int code = *run_error();
            if (code == 13) denial = 13;
            else if (code != 2 && code != 20) return code;
        } else if (!denial) {
            denial = 63;
        }
        if (!path[dir]) break;
        path += dir + 1;
    }
    return denial ? denial : 2;
}
static int command(int argc, char **argv, char **inherit) {
    int i = 1, clear = 0;
    for (; i < argc && argv[i][0] == '-'; ++i) {
        const char *arg = argv[i];
        if (!arg[1] || (arg[1] == '-' && !arg[2])) {
            clear |= !arg[1]; ++i; break;
        }
        if (arg[1] == 'i' && !arg[2]) { clear = 1; continue; }
        if (arg[1] == 'u' && !arg[2] && i+1 < argc) {
            const char *name = argv[++i];
            if (*name && !name[span(name, '=')]) continue;
        }
        output(2, "usage: env [-i] [-u name] [name=value ...] [command [args ...]]\n");
        return 1;
    }
    Size n = 0;
    if (!clear && inherit) while (inherit[n]) ++n;
    Size slots;
    if (__builtin_add_overflow(n, (Size)argc + 1, &slots) ||
        slots > (~(Size)0) / sizeof(char *)) return 1;
    char **values = run_malloc(slots * sizeof(char *));
    if (!values) { output(2, "env: cannot allocate environment\n"); return 1; }
    for (Size j = 0; j < n; ++j) values[j] = inherit[j];
    for (int j = 1; j < i; ++j)
        if (argv[j][0]=='-' && argv[j][1]=='u' && !argv[j][2]) {
            const char *name=argv[++j];
            const Size len=span(name,0);
            Size out=0;
            for (Size k=0; k<n; ++k)
                if (!name_is(values[k],name,len)) values[out++]=values[k];
            n=out;
        }
    for (; i < argc; ++i) {
        const Size len = span(argv[i], '=');
        if (argv[i][len] != '=') break;
        if (!len) { output(2, "env: empty variable name\n"); return 1; }
        Size j=0;
        while (j<n && !name_is(values[j],argv[i],len)) ++j;
        values[j]=argv[i];
        if (j==n) ++n;
    }
    values[n]=0;
    if (i == argc) {
        for (Size j=0; j<n; ++j)
            if (output(1, values[j]) || output(1, "\n")) return 1;
        return 0;
    }
    const int code = run(argv + i, values, n);
    output(2, "env: cannot execute ");
    output(2, argv[i]);
    output(2, code == 2 || code == 20 ? ": command or interpreter not found\n" : "\n");
    return code == 2 || code == 20 ? 127 : 126;
}
__attribute__((noreturn)) void entry(int argc, char **argv, char **envp) __asm__("_main");
__attribute__((noreturn)) void entry(int argc, char **argv, char **envp) {
    run_exit(command(argc, argv, envp));
    __builtin_unreachable();
}
