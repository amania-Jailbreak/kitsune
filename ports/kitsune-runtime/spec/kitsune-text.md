# Kitsune byte-oriented text utilities

This is original Kitsune source, not GNU coreutils or GNU grep. Install the three
independent Darwin-arm64 executables under /usr/bin. Each consumes real file or
pipe bytes; no launcher or output emulation.

* `grep [-EFicnv] [--] pattern [file ...]`: scoped C-locale ERE by default, also
  selected explicitly with -E, or binary-safe fixed strings with -F. -i folds
  ASCII only. -n prints one-based line numbers, -v inverts, -c counts matching
  records. Status 0/1/2 is selected/no selection/error. Filename prefixes for
  several operands. No BRE compatibility, recursion, pattern files or multiline
  expressions. Regex support and execution bounds are those of the existing
  original Kitsune ERE engine.
* `cut {-b list|-c list|-f list [-d byte] [-s]} [file ...]`: positions are
  one-based; support comma lists and closed/open ranges, suppress delimiter-free
  records with -s. C locale only: -c counts bytes exactly like -b. No Unicode,
  CSV quoting or GNU long options.
* `tr [-cCdst] SET1 [SET2]`: real binary translation, complement, deletion and
  squeezing, alphabetic/numeric byte ranges, named control escapes and octal.
  Repeat the final SET2 byte by default, or truncate SET1 with -t. Source and
  target sets expand to at most 4096 bytes. No character classes, equivalence
  classes, collating symbols or bracket repetition syntax.

grep and cut accept records of at most 65,536 bytes (not counting the separator)
and return an error on longer input. Like standard text tools these normalize the
last emitted unterminated record to a newline. tr is a binary streaming tool,
preserves NUL bytes as applicable and maintains squeeze state across reads.
