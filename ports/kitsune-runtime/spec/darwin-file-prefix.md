# Darwin arm64 FILE prefix

This original implementation uses the public LP64 ABI facts supplied by
the SDK declaration-only checks. The supported object offsets are the
cursor (0), read count (8), write count (12), flags (16), descriptor (18),
buffer base/size (24/32), and line limit (40). Kitsune's internal state
starts beyond the 152-byte Darwin object; remaining public fields are
reserved and are not implemented by this profile.

Unbuffered streams force the SDK inline operation to `__swbuf` or
`__srget`; those functions use the actual descriptor and normalize the
counter already decremented by the caller. Fully and line-buffered
output expose the real configured buffer and canonical cursor. C stdio
and the ABI fast path share that state, so flush, purge, mode changes,
and close handle bytes put directly into the SDK-visible buffer. Line
buffering calls out on a newline or at capacity and C operations use
the same backing store. EOF and I/O errors are reported in the same
public flags C routines read. The runtime continues to reject buffered
read-only streams and does not prefetch input or implement pushback,
foreign FILE objects, locking, cookie streams or other Darwin fields.
These limits are not changed by the larger public prefix.

To repeat the independent probe, build the original standalone runtime
with `build-stdio.sh NEW_DIRECTORY direct-data`, compile
`src/stdio_prefix_probe.c` for arm64 Darwin and link it with the
generated libSystem in the staged root (same flags as the existing
stdio test). Build a kernel with `KITSUNE_PAYLOAD_MAIN=/usr/bin/prefix-probe`,
and boot QEMU virt. It must print exact lines `UN:xy`, `FB:ok`, and
`kitsune stdio: Darwin inline FILE prefix PASS` and exit zero. An output
character discarded by purge must not appear.
