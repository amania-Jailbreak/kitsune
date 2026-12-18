# C/POSIX locale multibyte conversion

This original implementation supports the existing Kitsune C/POSIX locale:
ASCII only, MB_CUR_MAX=1, wchar_t is signed 32-bit on Darwin arm64, and
mbstate_t has 128 bytes and an all-zero initial representation. It is
stateless and does not modify a valid initialized conversion state. States
from other runtimes and multibyte locales (including UTF-8) are not supported.
Existing setlocale refuses unavailable locales.

Each conversion distinguishes invalid input (Darwin EILSEQ), zero/terminator,
and exhausted source/destination bounds. Restartable calls advance the input
pointer only for materialized conversion: on insufficient destination or
bounded source they leave it at the next character; valid complete write
stores NULL; errors leave the pointer at the offending byte/character.
Counting mode ignores output capacity and leaves the input pointer unchanged.
mbrtowc/mbrlen distinguish zero available bytes with (size_t)-2.

Host test compiles the unit with each public symbol renamed to k_<name>, runs
under UBSan, and covers single/bulk, null/reset, bounded, count-only, erroneous
bytes/wchars, unaffected unconsumed bytes, and reusable zero state. Darwin
public declaration-only compilation verifies wchar_t and mbstate_t ABI.
