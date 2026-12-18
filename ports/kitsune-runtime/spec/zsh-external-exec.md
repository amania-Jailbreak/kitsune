# First ordinary external commands
The opt-in KITSUNE_ORDINARY_SUPERVISOR=1 profile supports one live child of an
ordinary shell. After fork, the owner can block for pipe input, child exit,
or SIGCHLD. The child carries a private address space and user register state,
and shares eligible open descriptions with its owner. The launcher copies
arguments before changing user address spaces. The kernel currently allows
48 entries each for argv and envp, with 4096 combined string bytes including
terminators; the launch policy rejects excess with E2BIG, not truncation.
The reference fixture exercises the vector cap and the combined byte cap.
These are Kitsune implementation limits, not claims about XNU limits.

## Actual upstream shell acceptance
Boot arm64 upstream zsh with -f -c and the list below. Stage original Kitsune
/usr/bin/uname and /bin/ls with executable modes. Check the real output,
each exit marker, and the shell's status. Repeat for both cortex-a72 and
max,pauth-impdef=on under QEMU.

    uname -a; print -r -- UNAME-STATUS=$?
    ls /; print -r -- LS-STATUS=$?

These are separate child processes, not shell-builtins or aliases. A PATH
failure or one command aborting cannot count as a pass. This test does not
establish concurrent pipeline support, POSIX job control, an unrestricted
process tree, comprehensive Darwin ABI, or macOS binaries.

## Two real siblings and backpressure
The follow-up bounded profile permits two live ordinary child processes.
When a blocking pipe writer runs out of FIFO space, it saves the child
context. The suspended write resumes only with that child's user address
space selected and its descriptor checked. Caller-visible nonblocking and
close behavior still reports EAGAIN/EOF/EPIPE rather than injecting bytes.

Verify both CPU models with original producer and consumer from
build-zsh-external-probes.sh, with the fixture's nine visible root entries:

    setopt pipefail
    ls / | wc -l
    print -r -- PIPE-STATUS=$? $pipestatus
    pipe-producer | pipe-consumer
    print -r -- TRANSFER=$? $pipestatus

Expected count is 9, both status lines report 0 0 0, and the consumer
independently verifies all 17291 bytes plus EOF. The overall payload exits
0. A silent producer or a shell marker alone does not satisfy this test.
The kernel scheduler fixture also forces full/empty waits and verifies
invalid buffers, exact completion, nonblocking EAGAIN, and endpoint close.

The quiet-payload feature suppresses kernel log formatting during ordinary
guest execution, without changing guest bytes or disabling crash logging.
It does not enable foreground signal routing or grant permission to any
process; the regular diagnostic build keeps numbered syscall output.

## Foreground input slice
The scheduler gives each ordinary child an inherited process group. Group
lookup and targeted termination are limited to that session's known
members. Controlling terminal foreground selection is tested by sending a
real UART VINTR byte while the foreground child is reading. A background
child may not consume that input. The targeted child exits with SIGINT,
the unrelated sibling exits normally, and the owner reclaims the terminal.
Do not infer CPU-bound or asynchronous Ctrl+C delivery from this test.

## Interactive check
Build an ordinary payload with /bin/zsh, arguments -f and -i, TERM=vt100,
PS1=kitsune# followed by a space, and the same tools and test controls.
Use the quiet-payload feature and run check_interactive_cli_qemu.py with
the QEMU executable, ELF, CPU string and an output log path. This test
drives a live prompt, checks output and actual statuses, exercises count
and exact large transfer, confirms at least 513 calls without a trace
leak, and waits for a normal return to the kernel idle loop.
