# Native cat, head and tail

The CLI staging script builds three independent static AArch64 Mach-O tools
from `kitsune_stream.c`: `/bin/cat`, `/bin/head` and `/bin/tail`. They
use real Darwin BSD read, write, open, close, lseek, mmap and munmap. No shell
script stands in for a utility, and stream bytes are not interpreted as
strings or normalized. A terminal itself can still apply its usual output
processing. Write retries EINTR and partial writes; missing and broken
inputs/outputs report a numeric errno and a failing status.

- `cat [-u] [file ...]` concatenates in operand order. No file or `-` uses
  stdin. `-u` is already the default stream behavior (no stdio buffer).
- `head [-n lines | -c bytes] [file ...]` defaults to ten lines; `-c` is an
  extension. It preserves a seekable input cursor after the selected lines
  and does not read past the selected final newline on a pipe.
- `tail [-n [+|-]lines | -c [+|-]bytes] [file ...]` defaults to the last ten
  lines. `+N` uses a one-based position from the start; `+0` is treated as
  `+1`. Seekable suffixes use backwards page-sized reads and have no
  ring-size constraint. A pipe suffix retains at most 512 KiB. If that
  prevents determining the exact suffix, it reports E2BIG and does not
  publish an incomplete suffix. A short input can still be returned in full
  even when a request exceeds the pipe budget.

`--` ends option parsing. Multiple operands use named banners for head and
tail, but never for cat. These are the initial stream tools, not the GNU or
complete macOS feature sets (`tail -f`, cat visualization options, head
negative line counts and alternative binary units are not implemented).

Run `sh ports/kitsune-runtime/build-stream-tools-probe.sh NEW STAGED_ZSH_ROOTFS`
to build the exact-byte verifier and generated fixtures. The unmodified zsh
QEMU test boots the output root using `KITSUNE_ORDINARY_SUPERVISOR=1`,
`KITSUNE_PAYLOAD_MAIN=/bin/zsh` and `KITSUNE_PAYLOAD_ARGV` containing
`["-f","-c",...]`. Representative shell commands:

```sh
/bin/cat -u /stream-fixture/binary | /usr/bin/stream-check all
/bin/head -c13 /stream-fixture/binary | /usr/bin/stream-check first
/bin/tail -c517 /stream-fixture/binary | /usr/bin/stream-check last
/bin/tail -c +19829 /stream-fixture/binary | /usr/bin/stream-check last3
/bin/cat /stream-fixture/lines | /bin/head -n2
/bin/cat /stream-fixture/lines | /bin/tail -n2
/bin/cat /stream-fixture/lines | /bin/cat -
/bin/cat /stream-fixture/long-line | /bin/tail -n1
/bin/cat /stream-fixture/long-line | /bin/tail -c5
/bin/cat /stream-fixture/binary | /bin/head -c1
```

The first four compare all selected bytes of a 19,831-byte pattern through a
real pipe, including NUL bytes. The long line is 512 KiB plus one byte:
line suffix refuses E2BIG, while its last five bytes are still available.
Early head termination exercises the real producer's EPIPE. Missing operand,
invalid option, count overflow and a nonseekable input are tested separately.

For the >512 KiB pipe control, build with `--features quiet-payload`; this
disables the unrelated 512-syscall tracing ceiling for an ordinary guest.
On both QEMU max/IMPDEF and Cortex-A72, the large control confirms E2BIG,
five exact suffix bytes despite wrap, intact shorter inputs with a larger
requested byte count, and `tail -n +4` on a pipe.
