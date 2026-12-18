// SPDX-License-Identifier: MIT OR Apache-2.0
// Compile for an LP64 POSIX build host, not the guest. Use the host calendar
// only as an independent test oracle; the runtime does not link to it.
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <limits.h>
#include <time.h>
#include <string.h>
static int test_errno;
static int *test_error(void) { return &test_errno; }
#define __error test_error
#define gmtime_r kitsune_gmtime_r
#include "utc_time.c"
#undef gmtime_r
#undef __error
#define memset_s kitsune_memset_s
#include "explicit_wipe.c"
#undef memset_s

static void compare(long s) {
    time_t t = s;
    struct tm expected;
    CalendarTime found;
    assert(gmtime_r(&t, &expected));
    assert(kitsune_gmtime_r(&s, &found) == &found);
    assert(found.second == expected.tm_sec && found.minute == expected.tm_min
        && found.hour == expected.tm_hour && found.day == expected.tm_mday
        && found.month == expected.tm_mon && found.year == expected.tm_year
        && found.weekday == expected.tm_wday && found.yearday == expected.tm_yday
        && found.is_dst == 0 && found.utc_offset == 0 && !strcmp(found.zone, "UTC"));
}

int main(void) {
    compare(-1); compare(0); compare(951782400L); compare(4107542400L);
    for (long week = -20000; week <= 20000; week++)
        compare(week * 604800L - 1729);
    long extreme = LONG_MAX;
    CalendarTime tm;
    tm.year = 197;
    assert(!kitsune_gmtime_r(&extreme, &tm) && test_errno == 84 && tm.year == 197);
    extreme = LONG_MIN;
    assert(!kitsune_gmtime_r(&extreme, &tm) && test_errno == 84 && tm.year == 197);
    unsigned char b[] = {1, 2, 3, 4};
    assert(kitsune_memset_s(b, 3, 9, 2) == 0 && b[0] == 9 && b[1] == 9 && b[2] == 3);
    assert(kitsune_memset_s(b, 3, 8, 4) == 22 && b[2] == 8 && b[3] == 4);
    assert(kitsune_memset_s(b, (Size)-1, 0, 1) == 22 && b[0] == 8);
    assert(kitsune_memset_s(0, 0, 0, 0) == 22);
    return 0;
}
