# Bounded guest gzip proof

The optional recipe builds a Darwin arm64 Mach-O from unchanged official zlib
1.4 source and an original wrapper. Obtain `zlib-1.4.tar.xz` separately from
https://zlib.net/ and run `build-gzip-probe.sh NEW_PRIVATE_DIRECTORY ARCHIVE`.
The recipe verifies the official digest and keeps the upstream license next
to the artifact. Neither upstream source nor built files belong in the repo.

The partial CLI accepts `gzip -dc /path/to/file.gz`. Limits: one gzip member
only, maximum 256 KiB decoded output, no compression, stdin, recursion, or
package extraction. It checks the entire member's CRC, size and EOF before
emitting any raw output; error diagnostics go to stderr. An allocation cap
and read/write error checks fail closed.

The independent `--hex-proof GOOD BAD_CRC TRUNCATED` mode requires a good
member, an otherwise identical copy whose trailer CRC byte was flipped, and
a copy missing the last five bytes. For the genuine Homebrew GNU hello test,
the input SHA-256 was
`90e62f2bc18a74b2ce845e6d5b6b53b96a11e3ce304b83e6278fd3ca0fbed922`.
Stage these into a disposable no-network guest. Boot using `/bin/gzip` as the
selected Mach-O and pass the diagnostic mode plus three guest file paths.
The proof emits `G:` followed by hexadecimal bytes per output line, the
corruption and truncation rejection marker, and an end marker. Reconstruct the
bytes from those lines and compare with the 204,800-byte tar SHA-256
`fd17fb5d50af1a973491d643c4283a3566e5de35170eba3b5e2ed8f2898d27df`.
This does not extract, install, or execute the formula.
