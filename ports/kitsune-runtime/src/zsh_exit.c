/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Single-threaded process termination for the original Kitsune runtime. */
typedef void (*callback)(void);
typedef struct KitsuneStream Stream;
extern int fflush(Stream *);
extern int *__error(void);
extern _Noreturn void _exit(int);

enum { CALLBACK_CAPACITY = 64 };
static callback callbacks[CALLBACK_CAPACITY];
static unsigned count;
static int exiting;

int atexit(callback fn) {
    if (!fn) {
        *__error() = 22; /* EINVAL */
        return -1;
    }
    if (count == CALLBACK_CAPACITY) {
        *__error() = 12; /* ENOMEM */
        return -1;
    }
    callbacks[count++] = fn;
    return 0;
}

_Noreturn void _Exit(int status) {
    _exit(status);
}

_Noreturn void exit(int status) {
    /* Recursive exit has no standards-defined behavior. Terminate promptly
     * with the nested status rather than run callbacks twice or recurse. */
    if (exiting)
        _Exit(status);
    exiting = 1;
    while (count) {
        callback fn = callbacks[--count];
        callbacks[count] = 0;
        fn();
    }
    /* Flush all streams after callbacks; an error does not change status.
     * Current Kitsune stdio outputs directly, so it has no pending buffer. */
    (void)fflush(0);
    _Exit(status);
}

/* Private LC_MAIN C startup contract; only Kitsune's libc supplies this. */
_Noreturn void kitsune_libc_main_return(int status) {
    exit(status);
}
