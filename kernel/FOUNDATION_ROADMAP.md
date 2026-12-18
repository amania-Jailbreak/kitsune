# Kernel foundations after the single-task milestone

Keep QEMU aarch64 virt single-core while moving state ownership out of the
boot prototype. Each stage below has an observable gate;
partial boot probes do not count as a finished OS subsystem.

1. **IRQ and timers.** Start with GICv2 and one EL1 physical timer interrupt.
   The cooperative absolute Mach deadline wait and its timebase are the
   first user-facing slice. Next: signal/abort semantics and POSIX sleep.
   Gate: two waiters resume in deadline order, and the documented
   interrupted wait returns the required remaining interval.
2. **Block I/O and other drivers.** Modern virtio-mmio discovery and a
   single read-only virtio-blk queue are the first slice. Next: interrupt
   completion and a buffer cache. Gate: read known sectors from a drive
   image and propagate a failed read without presenting it as data. The
   existing PL011 console stays the initial diagnostic path.
3. **Real filesystem.** Route an independent read-only backend through the
   existing VFS. Use an HFS+ image first, based on the public format
   specification, and keep APFS a separate stage. Gate: enumerate the
   image, read and map a file, and launch a small image from the mounted
   filesystem. Refuse writes until a write contract is implemented.
4. **Process isolation.** Give each task its own address space and ownership
   of descriptors and process state before generalizing spawn, exec and
   wait. Use spawn first; full fork and COW come after address-space
   lifetime is reliable. Gate: two isolated tasks, an exec that does not
   change the other task, and one reaped status with no leaked resources.
5. **Signals.** Specify per-process dispositions and per-thread masks,
   then add delivery, sigreturn, sigaction, sigprocmask and kill. Gate:
   blocked signals stay pending, unblocking delivers, and sigreturn
   resumes the interrupted context; preserve the separate Mach exception
   port path.
6. **SMP.** Move scheduler, allocator, and interrupt state to well-defined
   per-CPU or synchronized ownership; then add PSCI startup, per-core
   timers, interprocessor interrupts, and TLB maintenance. Gate: two
   CPU IDs boot and execute isolated work without lost events or stale
   translations.

Block I/O and address-space isolation can advance independently once the
test infrastructure is in place. Full Apple dyld/libSystem integration is
a separate userland milestone, not a prerequisite for these kernel gates.
