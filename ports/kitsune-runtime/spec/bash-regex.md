# Bounded C-locale ERE for the Bash compatibility profile

Original implementation using public interfaces, no Apple implementation.
Darwin/arm64 declares regex_t as 32 bytes, alignment 8, with re_nsub at 8,
re_endp at 16, and its opaque implementation pointer at 24. regmatch_t is
two consecutive signed 64-bit offsets (16 bytes). Public flags/error numbers
were checked by compiling a separate declarations-only probe with Zig's
Darwin SDK. The library allocates its own opaque program and is not binary
interchangeable with regex objects compiled by another libc.

Supported: extended regular expressions over C-locale byte strings; literal
spelling mode; literals, concatenation, alternation, subexpression captures,
anchors, dot, ASCII ranges, POSIX named C-locale classes, negation, question
mark, star, plus, intervals {m}, {m,}, {m,n} (0–255); a documented ASCII
word-boundary extension for the exact Brew locale expressions. REG_ICASE,
REG_NOSUB, REG_NEWLINE, REG_NOTBOL, REG_NOTEOL and the bounded input-region
REG_STARTEND extension are accepted. Search is leftmost-longest over whole
matches for supported expressions, and uses left-to-right participation and
length to break capture ties. Deeply ambiguous repeated-capture and locale
tie cases are not claimed to be equivalent to Apple's implementation.

Not supported: BRE, backreferences, locale collation/equivalence elements,
non-C locales, implementation-defined Darwin enhancements besides literal
and STARTEND above, and unrecognized alphabetic escapes. Invalid patterns,
arguments and unsupported flags/constructs return documented Darwin error
codes, not a match/no-match substitute. Bounds are 384 AST nodes, 2048
instructions, 16 captures, 32 unbounded repeats, 256 pending choices, a
128-KiB input region and one million work steps per execution; finite
resource/complexity exhaustion is REG_ESPACE, not NOMATCH. The work-list
matcher uses a zero-width repetition guard; it is bounded, not a promise of
unbounded linear-time matching or complete POSIX/Darwin regex conformance.

Pinned Homebrew 7.0.21 examples inspected as call-context facts:
  - numeric version and configuration checks with anchors/digit ranges;
  - Git SHA lengths 40/64 via grouped alternation and repetition;
  - bin/brew environment whitelist via anchored prefix checks and groups;
  - optional UTF-8 locale detection with literal dot and word boundaries.

The host test compiles the runtime with symbols renamed to kitsune_reg*,
compares 2,916 conventional cases against host POSIX regex, and separately
tests all examples, malformed and unsupported inputs, errors, allocation
budgets, truncation, capture offsets, and binary STARTEND. No real network or
Homebrew installations are part of runtime testing.
