/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original getcwd on a genuine Darwin F_GETPATH operation. See
 * specs/working_directory_darwin.jsonl. No environment-derived path. */
typedef unsigned long Size;
extern int open(const char *, int, ...);
extern int close(int);
extern int *__error(void);
extern void *malloc(Size);
extern long kitsune_fd_getpath(int, char *);

char *getcwd(char *out, Size size) {
    enum { path_max = 1024, einval = 22, erange = 34, enomem = 12 };
    if (out && size == 0) {
        *__error() = einval;
        return 0;
    }
    const int previous = *__error();
    const int fd = open(".", 0);
    if (fd < 0) return 0;
    char buf[path_max];
    const long result = kitsune_fd_getpath(fd, buf);
    (void)close(fd);
    if (result < 0) {
        *__error() = (int)-result;
        return 0;
    }
    Size n = 0;
    do { ++n; } while (n < path_max && buf[n - 1] != 0);
    if (buf[n - 1] != 0 || (size != 0 && n > size)) {
        *__error() = erange;
        return 0;
    }
    if (!out) {
        out = malloc(size ? size : n);
        if (!out) {
            *__error() = enomem;
            return 0;
        }
    }
    for (Size i = 0; i < n; ++i) out[i] = buf[i];
    *__error() = previous;
    return out;
}
