// SPDX-License-Identifier: MIT OR Apache-2.0
// Original Gregorian UTC calendar conversion; Darwin LP64 struct tm layout.
typedef struct {
    int second, minute, hour, day, month, year, weekday, yearday, is_dst;
    long utc_offset;
    const char *zone;
} CalendarTime;
extern int *__error(void);
_Static_assert(sizeof(CalendarTime) == 56
    && __builtin_offsetof(CalendarTime, utc_offset) == 40,
    "Darwin LP64 calendar layout");
enum { INVALID = 22, OVERFLOW = 84, SECONDS_PER_DAY = 86400 };
static const char utc_name[] = "UTC";
static const int month_bases[] = {0,31,59,90,120,151,181,212,243,273,304,334};

CalendarTime *gmtime_r(const long *clock, CalendarTime *out) {
    if (!clock || !out) { *__error() = INVALID; return 0; }
    long day = *clock / SECONDS_PER_DAY;
    long tod = *clock % SECONDS_PER_DAY;
    if (tod < 0) { tod += SECONDS_PER_DAY; --day; }

    // Shift into a March-based proleptic Gregorian calendar; floor-division
    // gives a nonnegative day number within each complete 400-year cycle.
    const long z = day + 719468;
    const long era = (z < 0 ? z - 146096 : z) / 146097;
    const long offset = z - era * 146097;
    const long yoe = (offset - offset/1460 + offset/36524 - offset/146096)/365;
    long year = yoe + era*400;
    const long doy = offset - (365*yoe + yoe/4 - yoe/100);
    const long month_index = (5*doy + 2)/153;
    const int month_day = (int)(doy - (153*month_index + 2)/5 + 1);
    const int month = (int)(month_index + (month_index < 10 ? 3 : -9));
    year += month <= 2;
    if (year - 1900 < (-__INT_MAX__ - 1L) || year - 1900 > __INT_MAX__) {
        *__error() = OVERFLOW;
        return 0;
    }
    const int leap = year%4 == 0 && (year%100 != 0 || year%400 == 0);
    const long weekday = (day + 4) % 7;

    out->second = (int)(tod%60);
    out->minute = (int)(tod/60%60);
    out->hour = (int)(tod/3600);
    out->day = month_day;
    out->month = month - 1;
    out->year = (int)(year - 1900);
    out->weekday = (int)(weekday < 0 ? weekday + 7 : weekday);
    out->yearday = month_bases[month - 1] + month_day - 1 + (leap && month > 2);
    out->is_dst = 0;
    out->utc_offset = 0;
    out->zone = utc_name;
    return out;
}
