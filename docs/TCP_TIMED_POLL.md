# Finite TCP + pipe co-poll

The QEMU virt native active TCP profile can now wait for real descriptor
readiness when the caller is the sole runnable ordinary guest context.
An empty curl wake pipe may coexist with its TCP FD. Descriptor classes
already ready are returned by the existing immediate scan. The timed
path accepts TCP FDs, pipe FDs, and ignored negative FDs, with at least
one TCP FD and a 1–1000 ms timeout. Infinite waits, other descriptor mixes
that are not immediately ready, threads, PID1, or live children are
not silently treated as supported. FD lists still have the existing
128-entry cap.

The existing verified GICv2 hardware timer sleeps (WFE) in intervals of
at most 2 ms, with one absolute monotonic caller deadline and no timer
sleep extending past it. The opt-in network device's bounded RX pump
runs between slices; no network IRQ support or general scheduler wait
is claimed. A deliverable ordinary interval timer signal interrupts
with EINTR without overwriting revents. This is not general signal or
terminal wake integration. Virtio driver polls are processing work,
and host scheduling may defer observation of a deadline.

## Closed test

The isolated native test uses `kernel/tests/tcp_timed_poll_guest.c` and
`kernel/tests/check_tcp_stream.py --timed --mode fin`. Build the original
freestanding Mach-O with LLVM for arm64, link `-e _probe` without dylibs,
remove its unused LC_LOAD_DYLINKER using
`kernel/tests/make_rootfs_probe.py`'s `remove_dylinker` function, and place
it in a disposable staged root at `bin/probe`.

The ordinary test fixture needs direct-link setup without running a
second guest task: in a disposable private source copy only, initialize
`config` in `drivers/virtio_net/admin.rs::attach` to
`Some(Config { up: true, ip: [192, 0, 2, 2], prefix: 24 })` for this
closed test build. Do **not** make that the production default. Use
`KITSUNE_TCP_ACTIVE=1 KITSUNE_NET_ADMIN=1 KITSUNE_ORDINARY_SUPERVISOR=1
KITSUNE_PAYLOAD_MAIN=/bin/probe KITSUNE_PAYLOAD_DIR=<stage>`, then run the
checker with its localhost-only QEMU Ethernet peer for cortex-a72 and
max,pauth-impdef=on. The guest checks elapsed monotonic time, untouched
results on EINTR, a ready real pipe, application byte equality and FIN.
It also verifies refusal above the documented timeout cap, for a pipe-only
timed wait, and while a real runnable child exists, then reaps the child.
