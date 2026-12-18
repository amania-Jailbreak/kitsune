// SPDX-License-Identifier: MIT OR Apache-2.0
// Get the actual enforced descriptor capacity published to sysconf.
extern long sysconf(int);
extern int *__error(void);
int getdtablesize(void) {
    const long capacity = sysconf(5); // Darwin _SC_OPEN_MAX
    if (capacity < 0) return -1;
    if (capacity > __INT_MAX__) {
        *__error() = 84; // Darwin EOVERFLOW
        return -1;
    }
    return (int)capacity;
}
